package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The IDs of the stored findings mean nothing without the key they were made
// with, so a lost key is not replaced.
func TestReviewRefusesLostKey(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "first", 1)
	key := filepath.Join(m.home, "review", "key")
	info, err := os.Stat(key)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 32 {
		t.Fatalf("key file: %v, %v", info, err)
	}
	content := readFile(t, key)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	commit(t, m.repo, "b.txt", "two\n")
	state := m.state()
	m.review().want(t, "lost", 2, "review/key")

	// Another repository uses the same key.
	other := newRepo(t)
	config := readFile(t, filepath.Join(m.home, "config.toml"))
	table := strings.Replace(strings.TrimPrefix(registered(other, "public", ""), "version = 1\n"), "demo", "other", 1)
	write(t, m.home, "config.toml", config+table)
	invoke(t, other, "", nil, "review", "--home", m.home).want(t, "lost, other repository", 2, "review/key")
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Errorf("a new key was made (%v)", err)
	}
	if m.calls() != 1 || m.state() != state {
		t.Errorf("%d calls, state\n%s", m.calls(), m.state())
	}

	write(t, m.home, "review/key", content[:31])
	m.review().want(t, "short key", 2, "damaged")
	write(t, m.home, "review/key", content)
	m.review().want(t, "restored", 1, "a.txt@")
}

func TestReviewRefusesDamagedState(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "first", 1)
	good := m.state()
	for name, state := range map[string]string{
		"empty":         "",
		"cut short":     good[:len(good)/2],
		"later version": strings.Replace(good, `"version": 1`, `"version": 2`, 1),
		"later member":  strings.Replace(good, `"version": 1`, `"version": 1, "dismissed": []`, 1),
		"unknown code":  strings.Replace(good, `"other"`, `"zqsecret"`, 1),
		"no line":       strings.Replace(good, `"line": 1`, `"line": 0`, 1),
		"broken name":   strings.Replace(good, `"a.txt"`, `"\"a.txt"`, 1),
	} {
		if state == good {
			t.Fatalf("%s: nothing was replaced in\n%s", name, good)
		}
		write(t, m.home, "review/demo.json", state)
		got := m.review("--full")
		got.want(t, name, 2, "review state of demo")
		if strings.Contains(got.out+got.err, "zqsecret") || m.state() != state {
			t.Errorf("%s: %+v, state\n%s", name, got, m.state())
		}
	}
	if m.calls() != 1 {
		t.Errorf("%d calls", m.calls())
	}
}

// Two reviews of one repository would overwrite each other's findings.
func TestReviewRefusesSecondRun(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	unlock := holdReview(t, m.home)
	m.review().want(t, "while another one runs", 2, "running")
	if m.calls() != 0 {
		t.Error("the model was started")
	}
	unlock()
	m.review().want(t, "alone", 0)
}

// holdReview takes the lock of a running review of the repository "demo".
func holdReview(t *testing.T, home string) (unlock func()) {
	t.Helper()
	write(t, home, "review/demo.lock", "")
	f, err := os.Open(filepath.Join(home, "review", "demo.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	return func() { _ = f.Close() }
}

// A second look at the same content does not move the position, but what it
// finds is stored.
func TestReviewStoresFindingOfFullReading(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first look", 0)
	m.says("flag", "one\tother\n")
	m.review("--full").want(t, "second look", 1, "a.txt@")
	m.review().want(t, "nothing new", 1, "a.txt@")
}

// Git allows any byte in a file name, the state is JSON: a name that is not
// UTF-8 has to come back as it is, and apart from one that looks like it.
//
// covers: A1
func TestReviewReportsSuspiciousInNameThatIsNotUTF8(t *testing.T) {
	t.Parallel()
	const odd, lookalike = "caf\xe9.txt", `"caf\xe9.txt"`
	m := newModel(t)
	m.review().want(t, "first", 0)
	m.says("flag", "Quillfeather\tperson\n")
	// Not every file system can hold such a name, the index can.
	put := func(text string, names ...string) {
		blob := filepath.Join(t.TempDir(), "blob")
		write(t, filepath.Dir(blob), "blob", text)
		id := git(t, m.repo, "hash-object", "-w", blob)
		for _, name := range names {
			git(t, m.repo, "update-index", "--add", "--cacheinfo", "100644,"+id+","+name)
		}
		git(t, m.repo, "commit", "-q", "-m", "work")
	}

	put("ask Quillfeather\n", odd, lookalike)
	found := short(t, m.repo, "HEAD")
	places := []string{"\n" + odd + "@" + found + ":1: person: ", lookalike + "@" + found + ":1: person: ", "2 suspicious"}
	check := func(name string, got result, calls int) {
		t.Helper()
		got.out = "\n" + got.out
		got.want(t, name, 1, places...)
		if done, target := m.position(); done != m.head() || target != "" || m.calls() != calls {
			t.Errorf("%s: position %s, %s after %d calls; HEAD is %s", name, done, target, m.calls(), m.head())
		}
	}
	check("found", m.review(), 2)
	check("nothing new", m.review(), 2)

	put("new\nask Quillfeather\n", odd)
	check("moved", m.review(), 3)

	put("new\n", odd)
	places = []string{odd + "@" + found + ":1: no longer at HEAD", lookalike + "@" + found + ":1: person: ", "1 suspicious"}
	check("line gone", m.review(), 4)
}
