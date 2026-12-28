package vault_test

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/andrewrong/privguard/internal/newer"
	"github.com/andrewrong/privguard/internal/vault"
)

func TestUnreadableFilesAreRefused(t *testing.T) {
	t.Parallel()
	const good = "privguard-vault 1\nrefreshed 2000-01-01T00:00:00Z\nfp total 0123456789abcdef\n"
	for _, c := range []struct {
		name, file, content string
		want                error
	}{
		{"as written", "example.fp", good, nil},
		{"empty", "example.fp", "", vault.ErrDamaged},
		{"not a vault", "example.fp", "hello\n", vault.ErrDamaged},
		{"later version", "example.fp", strings.Replace(good, " 1\n", " 2\n", 1), newer.Err},
		{"version 0", "example.fp", strings.Replace(good, " 1\n", " 0\n", 1), vault.ErrVersion},
		{"negative version", "example.fp", strings.Replace(good, " 1\n", " -2\n", 1), vault.ErrVersion},
		{"no number", "example.fp", strings.Replace(good, " 1\n", " 2.5\n", 1), vault.ErrVersion},
		{"cut short", "example.fp", good[:len(good)-1], vault.ErrDamaged},
		{"short fingerprint", "example.fp", strings.Replace(good, "abcdef", "abcd", 1), vault.ErrDamaged},
		{"unknown line", "example.fp", good + "note\n", vault.ErrDamaged},
		{"wrong time", "example.fp", strings.Replace(good, "T00", " 00", 1), vault.ErrDamaged},
		{"short key", "key", "k", vault.ErrDamaged},
		{"long key", "key", strings.Repeat("k", 33), vault.ErrDamaged},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			v := mustOpen(t, home)
			total := vault.Value{Category: "total", Text: "1357924.6"}
			mustAdd(t, v, total)
			if err := os.WriteFile(path(home, c.file), []byte(c.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := vault.Open(home, "example"); !errors.Is(err, c.want) {
				t.Errorf("open: got error %v, want %v", err, c.want)
			}
			if c.want == nil {
				return
			}
			if _, err := v.Add(refresh, []vault.Value{total}); !errors.Is(err, c.want) {
				t.Errorf("add: got error %v, want %v", err, c.want)
			}
			if got := read(t, path(home, c.file)); got != c.content {
				t.Errorf("the refused file was changed to %q", got)
			}
			if !hits(v, "1357924.6") {
				t.Error("a refused add made the open vault forget its values")
			}
		})
	}
}

func TestBadNamesAreRefused(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, name := range []string{"", "../key", "a/b", ".hidden", "a\nb"} {
		if _, err := vault.Open(home, name); err == nil {
			t.Errorf("the vault name %q was accepted", name)
		}
	}
	v := mustOpen(t, home)
	// The second is a value given as the category by mistake.
	for _, category := range []string{"", "ab-1357924", "Total", "a b", "a\nb"} {
		_, err := v.Add(refresh, []vault.Value{{Category: category, Text: "1357924.6"}})
		if err == nil {
			t.Errorf("the category %q was accepted", category)
		} else if category != "" && strings.Contains(err.Error(), category) {
			t.Errorf("the error repeats the category: %v", err)
		}
	}
	if _, err := os.Stat(path(home, "")); !os.IsNotExist(err) {
		t.Errorf("a refused add wrote to the vault directory (stat: %v)", err)
	}
}

func TestValueOfTooManyGroupsIsSkipped(t *testing.T) {
	t.Parallel()
	for groups, want := range map[int]vault.Result{12: {Added: 1}, 13: {Skipped: 1}} {
		v := mustOpen(t, t.TempDir())
		text := strings.TrimSuffix(strings.Repeat("A1-", groups), "-")
		if got := mustAdd(t, v, vault.Value{Category: "total", Text: text}); got != want {
			t.Errorf("%d groups: got %+v, want %+v", groups, got, want)
		}
		if got := hits(v, text); got != (want.Added == 1) {
			t.Errorf("%d groups: recognised %v", groups, got)
		}
	}
}

func TestLastRefresh(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	v := mustOpen(t, home)
	if at, ok := v.LastRefresh(); ok {
		t.Errorf("a vault never written was refreshed at %v", at)
	}
	mustAdd(t, v)
	later := refresh.AddDate(0, 0, 1)
	if _, err := v.Add(later, nil); err != nil { // finds nothing new
		t.Fatal(err)
	}
	for name, v := range map[string]*vault.Vault{"the writer": v, "a new reader": mustOpen(t, home)} {
		if at, ok := v.LastRefresh(); !ok || !at.Equal(later) {
			t.Errorf("%s: got %v, %v, want %v", name, at, ok, later)
		}
	}
}

// Writers at the same time must not lose each other's fingerprints, nor make
// two keys.
func TestWritersAtTheSameTime(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	texts := []string{"1357924.6", "246813.5", "975318", "AB-135792"}
	var wg sync.WaitGroup
	for _, text := range texts {
		v := mustOpen(t, home)
		wg.Go(func() {
			if _, err := v.Add(refresh, []vault.Value{{Category: "total", Text: text}}); err != nil {
				t.Errorf("add: %v", err)
			}
		})
	}
	wg.Wait()
	v := mustOpen(t, home)
	for _, text := range texts {
		if !hits(v, text) {
			t.Errorf("%q was lost", text)
		}
	}
}
