package main

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/andrewrong/privguard/internal/vault"
)

// testdata/v1 holds files as privguard 1.0 reads and writes them, with invented
// content. They are never changed: a later 1.x has to read them as they are.

func v1(t *testing.T, name string) string {
	t.Helper()
	return readFile(t, filepath.Join("testdata", "v1", name))
}

// configKeys are the keys of config.toml that the code reads, such as
// "repo.approved_image.path".
func configKeys() []string {
	var keys []string
	var walk func(prefix string, t reflect.Type)
	walk = func(prefix string, t reflect.Type) {
		for f := range t.Fields() {
			key, inner := prefix+f.Tag.Get("toml"), f.Type
			if inner.Kind() == reflect.Slice || inner.Kind() == reflect.Pointer {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct {
				walk(key+".", inner)
				continue
			}
			keys = append(keys, key)
		}
	}
	walk("", reflect.TypeFor[fileConfig]())
	return keys
}

func TestV1ConfigStaysReadable(t *testing.T) {
	t.Parallel()
	home := newHome(t, v1(t, "config.toml"), word+"\n")
	got, err := loadConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	number := func(n int64) *int64 { return &n }
	yes, no := true, false
	example := repoConfig{Name: "example", Path: "/path/to/example", Visibility: "private", Types: []string{".csv", "Dockerfile.dev"}, Review: &yes}
	example.Approved = append(example.Approved, struct {
		Path   string `toml:"path"`
		SHA256 string `toml:"sha256"`
	}{"docs/logo.png", strings.Repeat("0123456789abcdef", 4)})
	want := fileConfig{
		Version: 1,
		Repos:   []repoConfig{example, {Name: "website", Path: "/path/to/website", Visibility: "public", Review: &no}},
		Vaults: []vault.Source{{Name: "example", Command: []string{"/path/to/export-values", "--all"},
			TimeoutSeconds: number(60), MaxAgeDays: number(7)}},
		Review: reviewConfig{Command: []string{"/path/to/ask-model", "--json"}, TimeoutSeconds: number(45),
			MaxPromptBytes: number(50000), MaxCalls: number(5), ContextLines: number(0)},
		Doctor: doctorConfig{Roots: []string{"/path/to/projects"}, Exclude: []string{"/path/to/projects/third-party"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the sample is read as\n%+v\nwant\n%+v", got, want)
	}

	// A key that 1.x adds goes into a sample of its own, config-1.<n>.toml.
	samples, err := filepath.Glob(filepath.Join("testdata", "v1", "config*.toml"))
	if err != nil {
		t.Fatal(err)
	}
	var used []string
	for _, name := range samples {
		var raw map[string]any
		meta, err := toml.DecodeFile(name, &raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(newHome(t, readFile(t, name), "")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		for _, key := range meta.Keys() {
			used = append(used, key.String())
		}
	}
	for _, key := range configKeys() {
		if !slices.Contains(used, key) {
			t.Errorf("no sample uses the key %s", key)
		}
	}
}

func TestV1FilesStayReadable(t *testing.T) {
	t.Parallel()

	t.Run("vault", func(t *testing.T) {
		t.Parallel()
		home := newHome(t, v1(t, "config.toml"), word+"\n")
		write(t, home, "vault/key", v1(t, "vault-key.txt"))
		write(t, home, "vault/example.fp", v1(t, "vault-example.txt"))
		check := func(text string) result {
			return invoke(t, t.TempDir(), text+"\n", nil, "check-text", "--home", home)
		}
		for _, value := range []string{total, totalAgain, accountText, accountBare} {
			check("paid "+value).want(t, "a stored value", 1, "stdin:1: real-data")
		}
		if got := check("paid 8642135.8 to FAKE-700124"); got != (result{}) {
			t.Errorf("other values: %+v", got)
		}
	})

	t.Run("manifest", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		data := v1(t, "sample.fake.json")
		write(t, dir, "sample.fake.json", data)
		write(t, dir, "sample.fake.meta.json", v1(t, "sample.fake.meta.json"))
		check := func() result { return invoke(t, dir, "", nil, "fake", "--check", "sample.fake.json") }
		if got := check(); got != (result{}) {
			t.Errorf("as it was written: %+v", got)
		}
		// It is a pair of privguard's own, so --out may replace it.
		invoke(t, dir, `{"n":1}`, nil, "fake", "--seed", "1", "--out", "sample.fake.json", "-").want(t, "replaced", 0)
		check().want(t, "the new pair", 0)
		write(t, dir, "sample.fake.meta.json", v1(t, "sample.fake.meta.json"))
		check().want(t, "other data", 1, "changed since")
	})

	t.Run("review state", func(t *testing.T) {
		t.Parallel()
		const suspicious, unread, dismissed = "19d26a87", "af48c4c8", "adb926ae"
		m := newModel(t)
		first := m.head()
		commit(t, m.repo, "notes.txt", "ask Quillfeather\na line without an answer\nlooked at before\nthe last line\n")
		write(t, m.home, "review/key", v1(t, "review-key.txt"))
		// Only the ids of the commits depend on the repository.
		write(t, m.home, "review/demo.json", strings.NewReplacer(
			strings.Repeat("1", 40), first, strings.Repeat("2", 40), m.head()).Replace(v1(t, "review-state.json")))
		m.says("flag", "Quillfeather\tperson\nlooked at before\tother\n")

		place := "notes.txt@" + short(t, m.repo, "HEAD")
		got := m.review()
		got.want(t, "goes on", 1, place+":1: person: ", "["+suspicious+"]", "not reviewed: "+place+":2-2: ", "review dismiss "+unread)
		if strings.Contains(got.out, dismissed) || strings.Contains(got.out, place+":3") {
			t.Errorf("a dismissed line is reported:\n%s", got.out)
		}
		// It went on after the second line, with the pieces that were stored.
		if m.calls() != 2 || !strings.Contains(m.material(1), "\n3: looked at before") || strings.Contains(m.material(1), "\n4: ") ||
			!strings.Contains(m.material(2), "\n4: the last line") {
			t.Errorf("%d calls", m.calls())
		}

		invoke(t, m.repo, "", nil, "review", "dismiss", "--home", m.home, suspicious, unread, dismissed).want(t, "dismiss", 0)
		// The lines still have the IDs they had, so none is a new finding.
		m.review("--full").want(t, "everything again", 0)
		if calls := m.calls(); calls != 3 {
			t.Errorf("%d calls", calls)
		}
	})
}
