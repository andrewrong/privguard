package homefile_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/andrewrong/privguard/internal/homefile"
)

// A process that is being started holds a copy of every open file for a moment.
// The copy must not keep a lock that was given back.
func TestUnlockDespiteCopy(t *testing.T) {
	t.Parallel()
	name := filepath.Join(t.TempDir(), "a.lock")
	unlock, err := homefile.TryLock(name)
	if err != nil {
		t.Fatal(err)
	}
	copyOf(t, name)
	unlock()
	again, err := homefile.TryLock(name)
	if err != nil {
		t.Fatalf("the lock is not given back: %v", err)
	}
	again()
}

// copyOf duplicates the open descriptor of the file name, as a fork does.
func copyOf(t *testing.T, name string) {
	t.Helper()
	want, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	for fd := 3; fd < 256; fd++ {
		dup, err := syscall.Dup(fd)
		if err != nil {
			continue // not open
		}
		f := os.NewFile(uintptr(dup), "copy")
		if info, err := f.Stat(); err == nil && os.SameFile(info, want) {
			t.Cleanup(func() { _ = f.Close() })
			return
		}
		_ = f.Close()
	}
	t.Fatal("the lock file is not open")
}
