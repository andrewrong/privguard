// Package homefile writes small files safely: the random keys of the config
// directory and files that are replaced as a whole. No error names a path, so
// that the location of the config directory is not printed.
package homefile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const keySize = 32

// The errors of a key that must not be used.
var (
	ErrDamaged = errors.New("the file is damaged")
	ErrKeyMode = errors.New("the key may be used by others: its mode must be 0600")
)

// Lock makes dir when it is missing and waits until no other writer uses it.
func Lock(dir string) (unlock func(), err error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create the directory: %w", WithoutPath(err))
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("lock the directory: %w", WithoutPath(err))
	}
	if err := flock(f, syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock the directory: %w", err)
	}
	return func() { release(f) }, nil
}

// ErrLocked is the error of TryLock while someone else holds the lock.
var ErrLocked = errors.New("the lock is held")

// TryLock takes the lock of the file name, which it makes when it is missing,
// or fails at once. The file stays there after unlock.
func TryLock(name string) (unlock func(), err error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, WithoutPath(err)
	}
	if err := flock(f, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { release(f) }, nil
}

// release gives the lock of f back. Closing alone would not while a process that
// is being started has a copy of the descriptor.
func release(f *os.File) {
	_ = flock(f, syscall.LOCK_UN) // when it fails, closing is what is left
	_ = f.Close()
}

func flock(f *os.File, how int) error {
	for {
		if err := syscall.Flock(int(f.Fd()), how); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// ReadKey is the key in the file name, or nil when there is none.
func ReadKey(name string) ([]byte, error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, WithoutPath(err)
	}
	defer func() { _ = f.Close() }() // only read
	info, err := f.Stat()
	if err != nil {
		return nil, WithoutPath(err)
	}
	if info.Mode().Perm()&^0o600 != 0 {
		return nil, ErrKeyMode
	}
	key, err := io.ReadAll(io.LimitReader(f, keySize+1))
	if err != nil {
		return nil, WithoutPath(err)
	}
	if len(key) != keySize {
		return nil, ErrDamaged
	}
	return key, nil
}

// CreateKey writes a new random key to the file name.
func CreateKey(name string) ([]byte, error) {
	key := make([]byte, keySize)
	_, _ = rand.Read(key) // never fails
	if err := Replace(name, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Replace gives the file name the content data, mode 0600, at once: a reader
// sees the old content or the new one.
func Replace(name string, data []byte) error {
	return ReplaceMode(name, data, 0o600)
}

// ReplaceMode is Replace with another mode.
func ReplaceMode(name string, data []byte, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), ".tmp-*") // mode 0600
	if err != nil {
		return WithoutPath(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone after the rename
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), name)
	}
	return WithoutPath(err)
}

// WithoutPath keeps the location of the config directory out of an error.
func WithoutPath(err error) error {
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
