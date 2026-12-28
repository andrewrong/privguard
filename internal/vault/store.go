package vault

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andrewrong/privguard/internal/homefile"
	"github.com/andrewrong/privguard/internal/newer"
)

// A fingerprint file is text: the header, then one line per refresh and one
// per fingerprint, in the order they were written.
//
//	privguard-vault 1
//	refreshed 2000-01-01T00:00:00Z
//	fp account 0123456789abcdef
const (
	headerPrefix    = "privguard-vault "
	formatVersion   = 1
	header          = headerPrefix + "1"
	refreshedPrefix = "refreshed "
	keyFile         = "key"
	fileSuffix      = ".fp"

	fingerprintSize = 8

	// validCategory also limits the digits of a category.
	categoryPattern = `[a-z0-9]+(?:[_-][a-z0-9]+)*`
)

// The errors of a vault that must not be used.
var (
	ErrDamaged    = homefile.ErrDamaged
	ErrVersion    = errors.New("the file has an unknown version")
	ErrKeyMode    = homefile.ErrKeyMode
	ErrKeyMissing = errors.New("there are fingerprints but the vault key is missing: restore vault/key")
)

var entryRE = regexp.MustCompile(`^fp (` + categoryPattern + `) ([0-9a-f]{16})$`)

type fingerprint [fingerprintSize]byte

// entry is one fingerprint line.
type entry struct {
	category string
	fp       fingerprint
}

func (e entry) line() string { return "fp " + e.category + " " + hex.EncodeToString(e.fp[:]) }

// load reads the files of the vault called name in dir.
func load(dir, name string) (state, error) {
	st := state{stored: map[fingerprint][]string{}}
	// Looked for before the key is read: a first Add writes the key first.
	written, err := hasFingerprints(dir)
	if err != nil {
		return state{}, err
	}
	if st.key, err = homefile.ReadKey(filepath.Join(dir, keyFile)); err != nil {
		return state{}, fmt.Errorf("read the vault key: %w", err)
	}
	if st.key == nil {
		if written {
			return state{}, ErrKeyMissing
		}
		return st, nil
	}
	data, err := os.ReadFile(filepath.Join(dir, name+fileSuffix))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return state{}, fmt.Errorf("read the fingerprints of %s: %w", name, homefile.WithoutPath(err))
	}
	if err := st.parse(data); err != nil {
		return state{}, fmt.Errorf("read the fingerprints of %s: %w", name, err)
	}
	return st, nil
}

// parse reads the content of a fingerprint file.
func (s *state) parse(data []byte) error {
	text, whole := strings.CutSuffix(string(data), "\n")
	lines := strings.Split(text, "\n")
	version, found := strings.CutPrefix(lines[0], headerPrefix)
	if !found {
		return ErrDamaged
	}
	// Before anything else: a later format may be written another way.
	if n, err := strconv.ParseUint(version, 10, 64); err == nil && n > formatVersion {
		return newer.Err
	}
	switch {
	case lines[0] != header:
		return ErrVersion
	case !whole:
		return ErrDamaged
	}
	for i, line := range lines[1:] {
		if err := s.parseLine(line); err != nil {
			return fmt.Errorf("line %d: %w", i+2, err)
		}
	}
	s.data = data
	return nil
}

func (s *state) parseLine(line string) error {
	if text, ok := strings.CutPrefix(line, refreshedPrefix); ok {
		at, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return ErrDamaged
		}
		s.refreshed = at
		return nil
	}
	m := entryRE.FindStringSubmatch(line)
	if m == nil || !ValidCategory(m[1]) {
		return ErrDamaged
	}
	e := entry{category: m[1]}
	_, _ = hex.Decode(e.fp[:], []byte(m[2])) // entryRE holds 16 hex digits
	s.remember(e)
	return nil
}

// hasFingerprints reports whether dir holds a fingerprint file of any vault.
func hasFingerprints(dir string) (bool, error) {
	files, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("read the vault directory: %w", homefile.WithoutPath(err))
	}
	return slices.ContainsFunc(files, func(f fs.DirEntry) bool { return strings.HasSuffix(f.Name(), fileSuffix) }), nil
}

// appendRefresh is the file content old, or that of a new file, followed by a
// refresh at now that adds entries.
func appendRefresh(old []byte, now time.Time, entries []entry) []byte {
	out := bytes.NewBuffer(slices.Clone(old))
	if len(old) == 0 {
		fmt.Fprintln(out, header)
	}
	fmt.Fprintln(out, refreshedPrefix+now.UTC().Format(time.RFC3339))
	for _, e := range entries {
		fmt.Fprintln(out, e.line())
	}
	return out.Bytes()
}
