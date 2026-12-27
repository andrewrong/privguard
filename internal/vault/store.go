package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// A fingerprint file is text: the header, then one line per refresh and one
// per fingerprint, in the order they were written.
//
//	privguard-vault 1
//	refreshed 2000-01-01T00:00:00Z
//	fp account 0123456789abcdef
const (
	headerPrefix    = "privguard-vault "
	header          = headerPrefix + "1"
	refreshedPrefix = "refreshed "
	keyFile         = "key"
	fileSuffix      = ".fp"

	keySize         = 32
	fingerprintSize = 8

	// validCategory also limits the digits of a category.
	categoryPattern = `[a-z0-9]+(?:[_-][a-z0-9]+)*`
)

// The errors of a vault that must not be used.
var (
	ErrDamaged    = errors.New("the file is damaged")
	ErrVersion    = errors.New("the file has an unknown version")
	ErrKeyMode    = errors.New("the vault key may be used by others: its mode must be 0600")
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
	if st.key, err = readKey(dir); err != nil {
		return state{}, err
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
		return state{}, fmt.Errorf("read the fingerprints of %s: %w", name, withoutPath(err))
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
	switch {
	case !strings.HasPrefix(lines[0], headerPrefix):
		return ErrDamaged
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

// lock makes dir when it is missing and waits until no other writer uses it.
func lock(dir string) (unlock func(), err error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create the vault directory: %w", withoutPath(err))
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("lock the vault directory: %w", withoutPath(err))
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock the vault directory: %w", err)
	}
	return func() { _ = f.Close() }, nil // closing gives the lock back
}

// readKey is the key in dir, or nil when there is none.
func readKey(dir string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, keyFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the vault key: %w", withoutPath(err))
	}
	defer func() { _ = f.Close() }() // only read
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read the vault key: %w", withoutPath(err))
	}
	if info.Mode().Perm()&^0o600 != 0 {
		return nil, ErrKeyMode
	}
	key, err := io.ReadAll(io.LimitReader(f, keySize+1))
	if err != nil {
		return nil, fmt.Errorf("read the vault key: %w", withoutPath(err))
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("read the vault key: %w", ErrDamaged)
	}
	return key, nil
}

// hasFingerprints reports whether dir holds a fingerprint file of any vault.
func hasFingerprints(dir string) (bool, error) {
	files, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("read the vault directory: %w", withoutPath(err))
	}
	return slices.ContainsFunc(files, func(f fs.DirEntry) bool { return strings.HasSuffix(f.Name(), fileSuffix) }), nil
}

// createKey writes a new random key.
func createKey(dir string) ([]byte, error) {
	key := make([]byte, keySize)
	_, _ = rand.Read(key) // never fails
	if err := replaceFile(filepath.Join(dir, keyFile), key); err != nil {
		return nil, fmt.Errorf("write the vault key: %w", err)
	}
	return key, nil
}

// replaceFile gives the file name the content data, mode 0600, at once: a
// reader sees the old content or the new one.
func replaceFile(name string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), ".tmp-*") // mode 0600
	if err != nil {
		return withoutPath(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone after the rename
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	return withoutPath(err)
}

// withoutPath keeps the location of the config directory out of an error.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return linkErr.Err
	}
	return err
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
