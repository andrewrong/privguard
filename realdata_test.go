package privguard

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrewrong/privguard/internal/vault"
)

// vaultDir is a config directory whose vaults hold values, each vault all of
// them.
func vaultDir(tb testing.TB, values []string, names ...string) string {
	tb.Helper()
	home := tb.TempDir()
	config := "version = 1\n"
	var add []vault.Value
	for _, text := range values {
		add = append(add, vault.Value{Category: "total", Text: text})
	}
	for _, name := range names {
		config += "[[vault]]\nname = \"" + name + "\"\ncommand = [\"none\"]\n"
		v, err := vault.Open(home, name)
		if err != nil {
			tb.Fatal(err)
		}
		if res, err := v.Add(time.Unix(0, 0), add); err != nil || res.Skipped > 0 {
			tb.Fatalf("fill the vault: %+v, %v", res, err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(config), 0o600); err != nil {
		tb.Fatal(err)
	}
	return home
}

func mustLoad(tb testing.TB, home string) *Vault {
	tb.Helper()
	v, err := LoadVault(home)
	if err != nil {
		tb.Fatal(err)
	}
	return v
}

// covers: A8
func TestVaultLookupIsCached(t *testing.T) {
	// Two values in several writings, one of them stored, in two vaults.
	t.Parallel()
	known := mustLoad(t, vaultDir(t, []string{"8642135.7"}, "first", "second"))
	sc := mustScanner(t, Config{Vault: known})
	text := strings.Repeat("a 8642135.7\nb $8642135.70\nc 7531864.2\nd (7531864.20)\nno value\n", 20)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if got := len(sc.ScanText("text", text)); got != 40 {
				t.Errorf("%d findings, want 40", got)
			}
		})
	}
	wg.Wait()
	if got := known.set.Computed(); got != 2 {
		t.Errorf("%d fingerprints computed for 2 different values", got)
	}
}

// wordFinder finds one word, as a caller's own ValueFinder may.
type wordFinder string

func (w wordFinder) FindValues(line string) [][2]int {
	if i := strings.Index(line, string(w)); i >= 0 {
		return [][2]int{{i, i + len(w)}}
	}
	return nil
}

func TestRedactMasksVaultValue(t *testing.T) {
	t.Parallel()
	known := mustLoad(t, vaultDir(t, []string{"8642135.7", "FAKE-700123"}, "example"))
	for _, c := range []struct {
		name   string
		finder ValueFinder
		in     string
		want   string
	}{
		{"amount", known, "x\npaid $8,642,135.70.", "x\npaid $[redacted:real-data]."},
		{"two values", known, "8642135.7 fake_700123", "[redacted:real-data] [redacted:real-data]"},
		{"nothing", known, "paid 7,531,864.20", "paid 7,531,864.20"},
		{"own finder", wordFinder("marmot"), "a marmot", "a [redacted:real-data]"},
	} {
		if got := mustScanner(t, Config{Vault: c.finder}).Redact(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := mustScanner(t, Config{Vault: known, SecretsOnly: true}).Redact("8642135.7"); got != "8642135.7" {
		t.Errorf("SecretsOnly: %q", got)
	}
}

func TestLoadVaultRefusesBadConfig(t *testing.T) {
	t.Parallel()
	if _, err := LoadVault(""); err == nil {
		t.Error("no home is accepted")
	}
	if _, err := LoadVault(t.TempDir()); err == nil {
		t.Error("a directory without config.toml is accepted")
	}
	for name, c := range map[string]struct {
		config string
		ok     bool
	}{
		"no vault, any repo": {"version = 1\n[[repo]]\nname = \"demo\"\n", true},
		"version":            {"version = 2\n", false},
		"misspelt table":     {"version = 1\n[[vaults]]\nname = \"example\"\n", false},
		"misspelt key":       {"version = 1\n[[vault]]\nname = \"example\"\ncommand = [\"x\"]\nmax_age = 3\n", false},
		"no command":         {"version = 1\n[[vault]]\nname = \"example\"\n", false},
	} {
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(c.config), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadVault(home); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// benchmarkFiles is about 100,000 lines of invented code and data in files of
// 1000 lines; one line in four holds numbers.
func benchmarkFiles() []string {
	random := rand.New(rand.NewPCG(1, 2))
	files := make([]string, 100)
	for i := range files {
		var b strings.Builder
		for n := range 1000 {
			switch n % 8 {
			case 0:
				fmt.Fprintf(&b, "  {\"id\": %d, \"net\": \"%d.%02d\"},\n", random.IntN(1e9), random.IntN(1e7), random.IntN(100))
			case 4:
				fmt.Fprintf(&b, "%d,%d,%d,open\n", random.IntN(1e8), random.IntN(1e8), random.IntN(1e8))
			default:
				fmt.Fprintf(&b, "\tresult%d, err := client.Fetch(ctx, request.Name, options...) // step %d\n", n%10, n)
			}
		}
		files[i] = b.String()
	}
	return files
}

// BenchmarkVaultScan is the scan of about 100,000 lines, without a vault and
// with 10,000 fingerprints, reading them and starting with no lookup cached.
func BenchmarkVaultScan(b *testing.B) {
	files := benchmarkFiles()
	values := make([]string, 10_000)
	for i := range values {
		values[i] = fmt.Sprintf("%d.25", 20_000_000+i*37)
	}
	home := vaultDir(b, values, "example")
	scan := func(b *testing.B, vault ValueFinder) {
		sc, err := New(Config{Vault: vault})
		if err != nil {
			b.Fatal(err)
		}
		for i, text := range files {
			sc.ScanText(fmt.Sprintf("file %d", i), text)
		}
	}
	b.Run("without", func(b *testing.B) {
		for b.Loop() {
			scan(b, nil)
		}
	})
	b.Run("with", func(b *testing.B) {
		for b.Loop() {
			scan(b, mustLoad(b, home))
		}
	})
}
