package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeOut runs fake --out name in dir on a document on standard input.
func fakeOut(t *testing.T, dir, doc, name string, args ...string) result {
	t.Helper()
	return invoke(t, dir, doc, nil, append([]string{"fake", "--seed", "1", "--out", name, "-"}, args...)...)
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// manifestOf is the manifest beside the data file name, as plain JSON.
func manifestOf(t *testing.T, dir, name string) map[string]any {
	t.Helper()
	var out map[string]any
	text := read(t, dir, strings.TrimSuffix(name, ".json")+".meta.json")
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("the manifest is not JSON: %v\n%s", err, text)
	}
	return out
}

// covers: A1
func TestFakeOutWritesManifest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	doc := `{"status":"open","who":"Zorptown","rows":[{"currency":"Quux","n":81234.5}]}`
	write(t, dir, "zq-input.json", doc)
	args := []string{"fake", "--seed", "737373", "--keep", "status", "--keep", "currency", "--keep", "status", "zq-input.json"}
	plain := invoke(t, dir, "", nil, args...)
	plain.want(t, "stdout", 0)
	got := invoke(t, dir, "", nil, append(args, "--out", "sample.fake.json")...)
	got.want(t, "out", 0)
	if got.out != "" {
		t.Errorf("--out also wrote to stdout: %s", got.out)
	}
	data := read(t, dir, "sample.fake.json")
	if data != plain.out {
		t.Errorf("the data file is not what stdout gets:\n%s\n%s", data, plain.out)
	}
	sum := sha256.Sum256([]byte(data))
	want := map[string]any{"version": 1.0, "generator": "privguard fake",
		"keep": []any{"status", "currency"}, "sha256": hex.EncodeToString(sum[:])}
	if m := manifestOf(t, dir, "sample.fake.json"); !reflect.DeepEqual(m, want) {
		t.Errorf("manifest %v, want %v", m, want)
	}
	text := read(t, dir, "sample.fake.meta.json")
	for _, absent := range []string{"737373", "zq-input", "Zorptown", "81234", "open", "Quux"} {
		if strings.Contains(text, absent) {
			t.Errorf("the manifest holds %q:\n%s", absent, text)
		}
	}
	for _, name := range []string{"sample.json", ".fake.json", "sample.fake.meta.json", "sample.FAKE.json", ""} {
		empty := t.TempDir()
		fakeOut(t, empty, doc, name).want(t, "name "+name, 2, "--out")
		if left, err := os.ReadDir(empty); err != nil || len(left) != 0 {
			t.Errorf("name %q: files %v, %v", name, left, err)
		}
	}
}

// covers: A6
func TestManifestHidesDataLikeKeys(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	digits, address := "order 81234567", "10."+"1.2.3"
	doc := `{"status":"open","who":"Zorptown","` + digits + `":1,"` + address + `":2,"at Zorptown":3}`
	got := fakeOut(t, dir, doc, "a.fake.json", "--keep", digits, "--keep", "status",
		"--keep", address, "--keep", "at Zorptown", "--keep", digits)
	got.want(t, "out", 0)
	m := manifestOf(t, dir, "a.fake.json")
	if !reflect.DeepEqual(m["keep"], []any{"status"}) || m["keep_hidden"] != 3.0 {
		t.Errorf("keep %v, keep_hidden %v; want [status] and 3", m["keep"], m["keep_hidden"])
	}
	text := read(t, dir, "a.fake.meta.json")
	for _, key := range []string{digits, "81234567", address, "Zorptown"} {
		if strings.Contains(text, key) {
			t.Errorf("the manifest holds %q:\n%s", key, text)
		}
	}
}

// A valid manifest lets nothing pass: the rules judge the data as any file.
func TestManifestIsNoPass(t *testing.T) {
	t.Parallel()
	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	doc := `{"contact":"` + email + `","n":1}`
	fakeOut(t, repo, doc, "a.fake.json", "--keep", "contact").want(t, "out", 0)
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "work")
	checkPush(t, repo, home).want(t, "check-push", 1, "a.fake.json@", "email [P2]")
}

// snapshot is every file below dir with its content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			out[e.Name()] = "directory"
			continue
		}
		out[e.Name()] = read(t, dir, e.Name())
	}
	return out
}

// covers: A3
func TestFakeOutWritesNothingOnRefusal(t *testing.T) {
	t.Parallel()
	const doc = `{"who":"Zorptown","note":"x"}`
	leak := `{"who":"Zorptown","note":"visit Zorptown"}`
	// pair writes a matching data file and manifest.
	pair := func(t *testing.T, dir string) {
		fakeOut(t, dir, `{"old":"Quuxville"}`, "a.fake.json").want(t, "first", 0)
	}
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		doc   string
		code  int
	}{
		{"self-check, no target", func(*testing.T, string) {}, leak, 1},
		{"self-check, matching target", pair, leak, 1},
		{"changed data", func(t *testing.T, dir string) { pair(t, dir); write(t, dir, "a.fake.json", "{}\n") }, doc, 2},
		{"data without manifest", func(t *testing.T, dir string) { write(t, dir, "a.fake.json", "{}\n") }, doc, 2},
		{"manifest without data", func(t *testing.T, dir string) {
			pair(t, dir)
			if err := os.Remove(filepath.Join(dir, "a.fake.json")); err != nil {
				t.Fatal(err)
			}
		}, doc, 2},
		{"unreadable manifest", func(t *testing.T, dir string) { pair(t, dir); write(t, dir, "a.fake.meta.json", "{}") }, doc, 2},
		{"manifest is a directory", func(t *testing.T, dir string) { write(t, dir, "a.fake.meta.json/x", "x") }, doc, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			c.setup(t, dir)
			before := snapshot(t, dir)
			got := fakeOut(t, dir, c.doc, "a.fake.json", "--keep", "note")
			got.want(t, c.name, c.code)
			if after := snapshot(t, dir); !reflect.DeepEqual(after, before) {
				t.Errorf("the files changed: %v, want %v", after, before)
			}
		})
	}
	t.Run("a matching pair is written again", func(t *testing.T) {
		dir := t.TempDir()
		pair(t, dir)
		before := snapshot(t, dir)
		fakeOut(t, dir, doc, "a.fake.json").want(t, "again", 0)
		after := snapshot(t, dir)
		if len(after) != 2 || after["a.fake.json"] == before["a.fake.json"] || after["a.fake.meta.json"] == before["a.fake.meta.json"] {
			t.Errorf("not written again, or files left over: %v", after)
		}
	})
}
