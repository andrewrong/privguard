package vault_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/vault"
)

// path is the file called name of the vault directory under home.
func path(home, name string) string { return filepath.Join(home, "vault", name) }

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStoreHoldsNoValues(t *testing.T) {
	// covers: A4
	t.Parallel()
	home := t.TempDir()
	mustAdd(t, mustOpen(t, home),
		vault.Value{Category: "total", Text: "$1,357,924.60"},
		vault.Value{Category: "account", Text: "ab-135792"},
		vault.Value{Category: "account", Text: "13579"})

	// The fingerprint, computed here from its definition.
	fp := func(normalized string) string {
		mac := hmac.New(sha256.New, []byte(read(t, path(home, "key"))))
		mac.Write([]byte(normalized))
		return hex.EncodeToString(mac.Sum(nil)[:8])
	}
	want := strings.Join([]string{
		"privguard-vault 1",
		"refreshed 2000-01-01T00:00:00Z",
		"fp total " + fp("1357924.6"),
		"fp account " + fp("AB135792"),
		"",
	}, "\n")
	if got := read(t, path(home, "example.fp")); got != want {
		t.Errorf("the file holds\n%s\nwant\n%s", got, want)
	}

	entries, err := os.ReadDir(filepath.Join(home, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("the vault directory holds %v, want the key and one fingerprint file", entries)
	}
	if !hits(mustOpen(t, home), "paid 1357924.6") {
		t.Error("the stored value is not recognised after opening the vault again")
	}
}

func TestKeyFilePermissions(t *testing.T) {
	// covers: A5
	t.Parallel()
	home := t.TempDir()
	total := vault.Value{Category: "total", Text: "1357924.6"}
	v := mustOpen(t, home)
	mustAdd(t, v, total)
	for name, want := range map[string]fs.FileMode{
		"":           fs.ModeDir | 0o700,
		"key":        0o600,
		"example.fp": 0o600,
	} {
		info, err := os.Stat(path(home, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode(); got != want {
			t.Errorf("mode of %q is %v, want %v", name, got, want)
		}
	}
	for _, mode := range []fs.FileMode{0o640, 0o604, 0o620, 0o700} {
		if err := os.Chmod(path(home, "key"), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := vault.Open(home, "example"); !errors.Is(err, vault.ErrKeyMode) {
			t.Errorf("open with key mode %v: got error %v, want %v", mode, err, vault.ErrKeyMode)
		}
		if _, err := v.Add(refresh, []vault.Value{total}); !errors.Is(err, vault.ErrKeyMode) {
			t.Errorf("add with key mode %v: got error %v, want %v", mode, err, vault.ErrKeyMode)
		}
	}
}

func TestMissingKeyIsNotRecreated(t *testing.T) {
	// covers: A6
	t.Parallel()
	home := t.TempDir()
	total := vault.Value{Category: "total", Text: "1357924.6"}
	v := mustOpen(t, home)
	mustAdd(t, v, total)
	before := read(t, path(home, "example.fp"))
	if err := os.Remove(path(home, "key")); err != nil {
		t.Fatal(err)
	}

	// The key is that of every vault of the directory, so another name is
	// refused as well.
	for _, name := range []string{"example", "other"} {
		if _, err := vault.Open(home, name); !errors.Is(err, vault.ErrKeyMissing) {
			t.Errorf("open %s: got error %v, want %v", name, err, vault.ErrKeyMissing)
		}
	}
	if _, err := v.Add(refresh, []vault.Value{total}); !errors.Is(err, vault.ErrKeyMissing) {
		t.Errorf("add: got error %v, want %v", err, vault.ErrKeyMissing)
	}
	if _, err := os.Stat(path(home, "key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the key was made again (stat: %v)", err)
	}
	if got := read(t, path(home, "example.fp")); got != before {
		t.Errorf("the fingerprints changed to\n%s", got)
	}
}

func TestStoreOnlyAppends(t *testing.T) {
	// covers: A7
	t.Parallel()
	home := t.TempDir()
	first := vault.Value{Category: "total", Text: "1357924.6"}
	second := vault.Value{Category: "account", Text: "AB-135792"}
	stale := mustOpen(t, home) // opened before anything was written
	mustAdd(t, mustOpen(t, home), first)
	before := read(t, path(home, "example.fp"))

	res, err := stale.Add(refresh.AddDate(0, 0, 1), []vault.Value{first, second, second})
	if err != nil {
		t.Fatal(err)
	}
	if want := (vault.Result{Added: 1}); res != want {
		t.Errorf("add: got %+v, want %+v", res, want)
	}
	added, kept := strings.CutPrefix(read(t, path(home, "example.fp")), before)
	if !kept {
		t.Fatalf("the file no longer starts with\n%s", before)
	}
	lines := strings.Split(added, "\n")
	if len(lines) != 3 || lines[0] != "refreshed 2000-01-02T00:00:00Z" || !strings.HasPrefix(lines[1], "fp account ") {
		t.Errorf("appended %q, want the refresh and one fingerprint", lines)
	}
	for name, v := range map[string]*vault.Vault{"the writer": stale, "a new reader": mustOpen(t, home)} {
		if got, want := v.Match("1357924.60 for AB135792"), []string{"account", "total"}; !slices.Equal(got, want) {
			t.Errorf("%s recognises %q, want %q", name, got, want)
		}
	}
}
