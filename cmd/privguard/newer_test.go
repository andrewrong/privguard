package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newerSays is what a file of a later format is answered with.
const newerSays = "written by a newer version of privguard; upgrade it"

// covers: A1
func TestNewerConfigSaysUpgrade(t *testing.T) {
	t.Parallel()
	for name, config := range map[string]string{
		"unknown key":   "version = 2\nlater = true\n",
		"unknown table": "version = 7\n[later]\nx = 1\n",
		"another type":  "version = 2\nrepo = \"later\"\n",
		"nothing else":  "version = 2\n",
	} {
		repo, home := newRepo(t), newHome(t, config, word+"\n")
		for command, got := range map[string]result{
			"check-push": checkPush(t, repo, home),
			"check-text": invoke(t, repo, "hello\n", nil, "check-text", "--home", home),
			"refresh":    invoke(t, repo, "", nil, "vault", "refresh", "--home", home, "example"),
		} {
			got.want(t, name+", "+command, 2, "config.toml", newerSays)
			if strings.Contains(got.err, "unknown keys") || strings.Contains(got.err, "cannot be read") {
				t.Errorf("%s, %s: %s", name, command, got.err)
			}
		}
		if now := read(t, home, "config.toml"); now != config {
			t.Errorf("%s: config.toml is now %q", name, now)
		}
	}
}

// covers: A2
func TestNewerReviewStateSaysUpgradeAndStays(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "first", 1)
	good := m.state()
	for name, state := range map[string]string{
		"later member":  strings.Replace(good, `"version": 1`, `"version": 2, "later": []`, 1),
		"another type":  strings.Replace(good, `"version": 1`, `"version": 3, "split": "later"`, 1),
		"version alone": `{"later":{},"version":2}`,
	} {
		write(t, m.home, "review/demo.json", state)
		for command, got := range map[string]result{
			"review":  m.review("--full"),
			"dismiss": invoke(t, m.repo, "", nil, "review", "dismiss", "--home", m.home, "01234567"),
		} {
			got.want(t, name+", "+command, 2, "review state of demo", newerSays)
		}
		if m.state() != state {
			t.Errorf("%s: the state is now\n%s", name, m.state())
		}
	}
	if m.calls() != 1 {
		t.Errorf("%d calls", m.calls())
	}

	// Without the key, the states tell whether a new one may be made.
	later := `{"version":2,"later":[]}`
	write(t, m.home, "review/other.json", later)
	for _, name := range []string{"demo.json", "key"} {
		if err := os.Remove(filepath.Join(m.home, "review", name)); err != nil {
			t.Fatal(err)
		}
	}
	m.review().want(t, "another repository's state", 2, newerSays)
	if now := read(t, m.home, "review/other.json"); now != later {
		t.Errorf("the other state is now\n%s", now)
	}
}

// covers: A3
func TestNewerManifestSaysUpgrade(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	data := m.generate("sample.fake.json", `{"n":1}`)
	good := read(t, m.repo, "sample.fake.meta.json")
	later := strings.Replace(good, `"version": 1`, `"version": 2, "later": true`, 1)
	if later == good {
		t.Fatalf("nothing was replaced in\n%s", good)
	}
	write(t, m.repo, "sample.fake.meta.json", later)
	check := func() result { return invoke(t, m.repo, "", nil, "fake", "--check", "sample.fake.json") }
	check().want(t, "check", 1, "sample.fake.json: ", newerSays)
	invoke(t, m.repo, `{"n":2}`, nil, "fake", "--seed", "1", "--out", "sample.fake.json", "-").
		want(t, "out", 2, newerSays)
	if read(t, m.repo, "sample.fake.json") != data || read(t, m.repo, "sample.fake.meta.json") != later {
		t.Error("the files were written")
	}
	m.commitAll()
	m.review().want(t, "review", 0)
	if got := m.heading(1, "sample.fake.json"); strings.Contains(got, verifiedMark) {
		t.Errorf("trusted: %s", got)
	}
}

// covers: A4
func TestNewerVaultStoreSaysUpgradeAndRefusesPush(t *testing.T) {
	repo := newRepo(t)
	home := vaultHome(t, "version = 1\n")
	file := "vault/" + vaultName + ".fp"
	for name, later := range map[string]string{
		"new lines":  "privguard-vault 2\nlater something\n",
		"cut short":  "privguard-vault 3",
		"no entries": "privguard-vault 10\n",
	} {
		write(t, home, file, later)
		got := checkPush(t, repo, home)
		got.want(t, name, 2, newerSays)
		source(t, "0", "account\t700123456\n", "")
		invoke(t, repo, "", nil, "vault", "refresh", "--home", home, vaultName).want(t, name+", refresh", 2, newerSays)
		// The source command ran in the config directory.
		t.Setenv(sourceMode, "")
		if now := read(t, home, file); now != later {
			t.Errorf("%s: the file is now %q", name, now)
		}
	}
}

// Only a version above the supported one is of a later privguard.
func TestSameVersionStaysStrict(t *testing.T) {
	t.Parallel()
	refused := func(name string, got result, says string) {
		t.Helper()
		got.want(t, name, got.code, says)
		if got.code == 0 || strings.Contains(got.out+got.err, "newer version") {
			t.Errorf("%s: %+v", name, got)
		}
	}

	for name, c := range map[string]struct{ config, says string }{
		"unknown key":      {"version = 1\nlater = true\n", "unknown keys"},
		"no version":       {"later = true\n", "version = 1"},
		"version 0":        {"version = 0\nlater = true\n", "version = 1"},
		"negative version": {"version = -2\n", "version = 1"},
		"text version":     {"version = \"2\"\n", "config.toml"},
		"broken version":   {"version = 2.5\n", "config.toml"},
	} {
		home := newHome(t, c.config, word+"\n")
		refused(name, invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", home), c.says)
	}

	m := newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "first", 1)
	good := m.state()
	for name, version := range map[string]string{
		"unknown member":   `"version": 1, "later": []`,
		"no version":       `"later": []`,
		"version 0":        `"version": 0`,
		"negative version": `"version": -2`,
		"text version":     `"version": "2"`,
		"broken version":   `"version": 2.5`,
	} {
		write(t, m.home, "review/demo.json", strings.Replace(good, `"version": 1`, version, 1))
		refused("state, "+name, m.review("--full"), "review state of demo")
	}

	dir := t.TempDir()
	fakeOut(t, dir, `{"n":1}`, "a.fake.json").want(t, "fake", 0)
	meta := read(t, dir, "a.fake.meta.json")
	for name, version := range map[string]string{
		"unknown member": `"version": 1, "later": true`,
		"no version":     `"later": true`,
		"version 0":      `"version": 0`,
		"text version":   `"version": "2"`,
	} {
		write(t, dir, "a.fake.meta.json", strings.Replace(meta, `"version": 1`, version, 1))
		refused("manifest, "+name, invoke(t, dir, "", nil, "fake", "--check", "a.fake.json"), "the manifest cannot be read")
	}
}
