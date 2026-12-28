package hooks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/andrewrong/privguard/internal/homefile"
)

// Fault is why the pre-push of a directory does not check a push as Install
// meant it to.
type Fault string

func (f Fault) Error() string { return string(f) }

// The faults of Inspect.
const (
	Missing       Fault = "the hooks directory git uses has no pre-push"
	Foreign       Fault = "the pre-push git uses was not written by privguard install"
	Changed       Fault = "the pre-push git uses was changed, or is of another version of privguard"
	NotExecutable Fault = "the pre-push git uses is not executable, so git passes it over"
)

// maxScript bounds what is read of a pre-push; a generated one is far smaller.
const maxScript = 1 << 20

// Inspect reads the pre-push of dir and returns what it runs. The error is a
// Fault, or another one when the file cannot be read. It changes nothing.
func Inspect(dir string) (Check, error) {
	path := filepath.Join(dir, "pre-push")
	info, err := os.Stat(path) // git follows a symbolic link too
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR): // core.hooksPath may be /dev/null
		return Check{}, Missing
	case err != nil:
		return Check{}, fmt.Errorf("look at the pre-push: %w", homefile.WithoutPath(err))
	case !info.Mode().IsRegular(), info.Size() > maxScript:
		return Check{}, Foreign
	}
	text, err := os.ReadFile(path)
	if err != nil {
		return Check{}, fmt.Errorf("read the pre-push: %w", homefile.WithoutPath(err))
	}
	if !strings.HasPrefix(string(text), mark) {
		return Check{}, Foreign
	}
	if !Executable(path) { // whatever it says, git does not run it
		return Check{}, NotExecutable
	}
	c, ok := parsePrePush(string(text))
	if !ok || prePush(c) != string(text) {
		return Check{}, Changed
	}
	return c, nil
}

// LostForwarders names the hooks Install writes beside pre-push that dir does
// not hold as files this user may run: git passes over them, and with them the
// hooks of the repository.
func LostForwarders(dir string) []string {
	return slices.DeleteFunc(forwarded(), func(name string) bool { return Executable(filepath.Join(dir, name)) })
}

// Executable reports whether this user may run the file path.
func Executable(path string) bool {
	const mayExecute = 1 // X_OK
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && syscall.Access(path, mayExecute) == nil
}

// parsePrePush reads the variables at the head of a generated pre-push.
func parsePrePush(text string) (Check, bool) {
	_, rest, _ := strings.Cut(text, "\nprogram=")
	program, rest, ok := unquote(rest)
	if !ok {
		return Check{}, false
	}
	home, _, ok := unquote(strings.TrimPrefix(rest, "\nhome="))
	return Check{Program: program, Home: home}, ok
}

// unquote reads the word that Quote wrote at the start of text.
func unquote(text string) (word, rest string, ok bool) {
	var b strings.Builder
	for {
		inner, after, found := strings.Cut(strings.TrimPrefix(text, "'"), "'")
		if !found || !strings.HasPrefix(text, "'") {
			return "", "", false
		}
		b.WriteString(inner)
		if !strings.HasPrefix(after, `\'`) {
			return b.String(), after, true
		}
		b.WriteString("'")
		text = after[len(`\'`):]
	}
}
