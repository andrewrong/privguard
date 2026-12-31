package privguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// CommittedText is the lines of one committed file or commit message that a
// caller asked for. It is raw text: see Scanner.Withheld.
type CommittedText struct {
	Commit string
	Path   string // "" for a commit message
	Lines  []CommittedLine
	// Unread is why a file has no Lines: UnreadBinary or UnreadTooLarge.
	Unread string
}

// CommittedLine is one line with its 1-based number in the file or message.
type CommittedLine struct {
	Number int
	Text   string
	// InKey: the line is part of a private key that goes on over several lines
	// of the whole text, whether or not the caller asked for the others.
	InKey bool
	// InCurl: the line goes on a curl command of the lines before it that end
	// with a backslash, whether or not the caller asked for those.
	InCurl bool
}

// ContextText is a CommittedText together with the lines around its own.
type ContextText struct {
	CommittedText
	// Context are the other lines of the same version of the file that are
	// near Lines, in order. Like Lines it is raw text.
	Context []CommittedLine
}

// The files that are not read line by line.
const (
	UnreadBinary   = "binary"
	UnreadTooLarge = "too-large" // over MaxFileBytes
)

// CommitID is the full id of the commit rev names in dir; ok is false when
// there is no such commit.
func CommitID(ctx context.Context, dir, rev string) (id string, ok bool, err error) {
	out, err := gitOut(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", rev+"^{commit}")
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return strings.TrimSpace(string(out)), true, nil
}

// CommittedFiles reads the files of commit at paths as they are, raw like
// CommittedText. A path that is no file there is not in the result; a file over
// MaxFileBytes is there without content.
func CommittedFiles(ctx context.Context, dir, commit string, paths ...string) (map[string][]byte, error) {
	blobs, err := listBlobs(ctx, dir, commit)
	if err != nil {
		return nil, err
	}
	blobs = slices.DeleteFunc(blobs, func(b blobRef) bool { return !slices.Contains(paths, b.name) })
	out := map[string][]byte{}
	if len(blobs) == 0 {
		return out, nil
	}
	err = readBlobs(ctx, dir, blobs, func(b blobRef, content []byte, _ bool) {
		out[b.name] = bytes.Clone(content)
	})
	if err != nil {
		return nil, fmt.Errorf("read the files of %s: %w", shortID(commit), err)
	}
	return out, nil
}

// TreeTexts reads every tracked file of commit, in the order of the paths. A
// file without a line is left out.
//
// It serves the command of this repository and is not part of what
// docs/compatibility.md promises: a later 1.x may change or remove it.
func TreeTexts(ctx context.Context, dir, commit string) ([]CommittedText, error) {
	blobs, err := listBlobs(ctx, dir, commit)
	if err != nil {
		return nil, err
	}
	return readTexts(ctx, dir, commit, blobs, func(_ string, all []CommittedLine) []CommittedLine { return all })
}

// AddedTexts reads what the commits of base..head add, parents first: for each
// commit its message, then the added lines of its files in the order of the
// paths. For a merge only the lines that differ from every parent count. A
// text without such a line is left out.
func AddedTexts(ctx context.Context, dir, base, head string) ([]CommittedText, error) {
	texts, err := AddedTextsWithContext(ctx, dir, base, head, 0)
	if err != nil {
		return nil, err
	}
	var out []CommittedText
	for _, t := range texts {
		out = append(out, t.CommittedText)
	}
	return out, nil
}

// AddedTextsWithContext is AddedTexts with, for each file, the lines of that
// commit's version which are at most n lines before or after an added one. A
// commit message has none.
//
// It serves the command of this repository and is not part of what
// docs/compatibility.md promises: a later 1.x may change or remove it.
func AddedTextsWithContext(ctx context.Context, dir, base, head string, n int) ([]ContextText, error) {
	commits, err := listRevisions(ctx, dir, "--topo-order", base+".."+head)
	if err != nil {
		return nil, err
	}
	var out []ContextText
	for _, c := range commits {
		message, err := gitOut(ctx, dir, "log", "-1", "--no-show-signature", "--format=%B", c.id, "--")
		if err != nil {
			return nil, err
		}
		if lines := textLines(strings.TrimRight(string(message), "\n")); len(lines) > 0 {
			out = append(out, ContextText{CommittedText: CommittedText{Commit: c.id, Lines: lines}})
		}
		files, err := addedFiles(ctx, dir, c, n)
		if err != nil {
			return nil, err
		}
		out = append(out, files...)
	}
	return out, nil
}

// addedFiles reads the lines commit c adds to its files, and those at most n
// lines from them.
func addedFiles(ctx context.Context, dir string, c revision, n int) ([]ContextText, error) {
	names, err := changedNames(ctx, dir, c.id, c.parents)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	added, err := newLines(ctx, dir, c.id, c.parents)
	if err != nil {
		return nil, err
	}
	numbers := map[string]map[int]bool{}
	for _, name := range names {
		numbers[name] = map[int]bool{}
	}
	for _, a := range added {
		if in := numbers[a.file]; in != nil {
			in[a.line] = true
		}
	}
	blobs, err := listBlobs(ctx, dir, c.id)
	if err != nil {
		return nil, err
	}
	blobs = slices.DeleteFunc(blobs, func(b blobRef) bool { return numbers[b.name] == nil })
	around := map[string][]CommittedLine{}
	texts, err := readTexts(ctx, dir, c.id, blobs, func(path string, all []CommittedLine) []CommittedLine {
		around[path] = near(all, numbers[path], n)
		return slices.DeleteFunc(all, func(l CommittedLine) bool { return !numbers[path][l.Number] })
	})
	if err != nil {
		return nil, err
	}
	var out []ContextText
	for _, t := range texts {
		out = append(out, ContextText{CommittedText: t, Context: around[t.Path]})
	}
	return out, nil
}

// near are the lines of all, not in added themselves, at most n lines from one
// that is.
func near(all []CommittedLine, added map[int]bool, n int) []CommittedLine {
	wanted := map[int]bool{}
	for number := range added {
		for i := number - n; i <= number+n; i++ {
			wanted[i] = !added[i]
		}
	}
	var out []CommittedLine
	for _, l := range all {
		if wanted[l.Number] {
			out = append(out, l)
		}
	}
	return out
}

// readTexts reads the files blobs of commit; pick chooses among the lines of
// the file at path.
func readTexts(ctx context.Context, dir, commit string, blobs []blobRef,
	pick func(path string, all []CommittedLine) []CommittedLine) ([]CommittedText, error) {
	if len(blobs) == 0 {
		return nil, nil
	}
	var out []CommittedText
	err := readBlobs(ctx, dir, blobs, func(b blobRef, content []byte, tooBig bool) {
		t := CommittedText{Commit: commit, Path: b.name}
		switch {
		case tooBig:
			t.Unread = UnreadTooLarge
		case isBinary(content):
			t.Unread = UnreadBinary
		default:
			t.Lines = pick(b.name, textLines(string(content)))
		}
		if t.Unread != "" || len(t.Lines) > 0 {
			out = append(out, t)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("read the files of %s: %w", shortID(commit), err)
	}
	return out, nil
}

// textLines numbers the lines of text; the newline at the end starts none.
func textLines(text string) []CommittedLine {
	if text == "" {
		return nil
	}
	var out []CommittedLine
	inKey, onCurl := false, false
	for i, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		after := keyOpen(l, inKey)
		out = append(out, CommittedLine{Number: i + 1, Text: l, InKey: inKey || after, InCurl: onCurl})
		inKey, onCurl = after, gitleaks.GoesOnCurl(l, onCurl)
	}
	return out
}

// The first and the last line of a private key, a PGP or SSH2 one included.
var (
	keyBeginRE = regexp.MustCompile(`(?i)-{4,5} ?BEGIN[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)? ?-{4,5}`)
	keyEndRE   = regexp.MustCompile(`(?i)-{4,5} ?END[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)? ?-{4,5}`)
	// keyMarkerRE is either of the two.
	keyMarkerRE = regexp.MustCompile(`(?i)-{4,5} ?(BEGIN|END)[ A-Z0-9_-]{0,100}?PRIVATE KEY(?: BLOCK)? ?-{4,5}`)
)

// keyOpen reports whether a private key goes on after line, given whether one
// goes on before it. A key without an end goes on to the end of the text.
func keyOpen(line string, open bool) bool {
	for strings.Contains(line, "----") {
		next := keyBeginRE
		if open {
			next = keyEndRE
		}
		at := next.FindStringIndex(line)
		if at == nil {
			break
		}
		line, open = line[at[1]:], !open
	}
	return open
}
