package main

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var otherWord = "zq" + "other"

// compareHomes compares the repositories under an old and a new config.
func compareHomes(t *testing.T, old, new string, more ...string) result {
	t.Helper()
	args := append([]string{"compare", "--old-home", old, "--home", new}, more...)
	return invoke(t, t.TempDir(), "", nil, args...)
}

// covers: A1
func TestCompareReportsLostFinding(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, "b.txt", "x\n"+otherWord+"\n")
	old := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	new := newHome(t, "version = 1\n", word+"\n")
	r := compareHomes(t, old, new, repo)
	r.want(t, "a removed word", 1, filepath.Base(repo), "b.txt:2: owner-literal")
	if strings.Contains(r.out, otherWord) {
		t.Errorf("the output repeats a word:\n%s", r.out)
	}
}

// covers: A2
func TestCompareCountsHitsBeforeMerging(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	// Two hits of one kind on one line: the report of scan holds one line.
	commit(t, repo, "b.txt", word+" and "+otherWord+"\n")
	old := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	new := newHome(t, "version = 1\n", word+"\n")
	compareHomes(t, old, new, repo).want(t, "one of two", 1,
		"b.txt:1: owner-literal [P2]: was refused, now not found (1 hit(s))", "b.txt@")
}

const reasons = "reasons:\n  - id: sample\n    why: test\n"

// publish adds a bare remote to repo and pushes main to it.
func publish(t *testing.T, repo string) {
	t.Helper()
	remote := t.TempDir()
	git(t, remote, "init", "-q", "--bare")
	git(t, repo, "remote", "add", "origin", remote)
	git(t, repo, "push", "-q", "origin", "main")
}

// covers: A3
func TestCompareAllowFile(t *testing.T) {
	t.Parallel()
	marked := email + " privguard" + ":allow sample\n"
	files := t.TempDir()
	write(t, files, "other.yaml", "reasons:\n  - id: other\n    why: test\n")
	write(t, files, "sample.yaml", reasons)
	write(t, files, "bad.yaml", "reasons:\n  - id: sample\n")
	none, sample := filepath.Join(files, "other.yaml"), filepath.Join(files, "sample.yaml")

	repo := newRepo(t)
	commit(t, repo, "b.txt", marked)
	private := newHome(t, registered(repo, "private", ""), word+"\n")
	public := newHome(t, registered(repo, "public", ""), word+"\n")

	compareHomes(t, private, private, "--old-allow", none, "--allow", sample, repo).want(t, "a new allow entry", 1,
		"b.txt:1: email [P2]: was refused, now allowed (1 hit(s))", "b.txt@")
	compareHomes(t, public, public, "--old-allow", none, "--allow", sample, repo).want(t, "a public repository", 0)

	compareHomes(t, private, private, repo).want(t, "no remote-tracking ref", 0, "no remote-tracking ref")
	compareHomes(t, private, private, "--allow", filepath.Join(files, "gone.yaml"), repo).want(t, "no file", 2)
	compareHomes(t, private, private, "--old-allow", filepath.Join(files, "bad.yaml"), repo).want(t, "bad file", 2)
	compareHomes(t, private, private, "--allow", sample, repo, newRepo(t)).want(t, "two repositories", 2)

	// Without the flags the entries are those a remote has, as for check-push.
	pushed := newRepo(t)
	commit(t, pushed, ".privguard/allow.yaml", reasons)
	publish(t, pushed)
	commit(t, pushed, "b.txt", marked)
	compareHomes(t, newHome(t, registered(pushed, "public", ""), word+"\n"),
		newHome(t, registered(pushed, "private", ""), word+"\n"), pushed).want(t, "the entries of the remote", 1,
		"b.txt:1: email [P2]: was refused, now allowed")
}

// covers: A4
func TestCompareReportsLoosenedSettings(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	project := "zq" + "project"
	digest := strings.Repeat("0123456789abcdef", 4)
	image := func(path string) string {
		return "[[repo.approved_image]]\npath = \"" + path + "\"\nsha256 = \"" + digest + "\"\n"
	}
	source := "[[vault]]\nname = \"ledger\"\ncommand = [\"export-values\"]\n"
	home := func(config, global, own string) string {
		h := newHome(t, config, global)
		write(t, h, "words/demo.txt", own)
		return h
	}
	public := registered(repo, "public", "")
	both := word + "\n" + otherWord + "\n"
	for name, c := range map[string]struct {
		old, new string
		want     string // "": nothing is loosened
	}{
		"a global word less":  {home(public, both, ""), home(public, word+"\n", ""), "the global words list has 1 word(s) fewer"},
		"a project word less": {home(public, word, project), home(public, word, ""), "the project words list has 1 word(s) fewer"},
		"public to private": {home(public, word, ""), home(registered(repo, "private", ""), word, ""),
			"registered as private, was judged as public"},
		"a type more": {home(public, word, ""), home(registered(repo, "public", "types = [\".csv\"]\n"), word, ""),
			"[[repo]] types has 1 new entry(s)"},
		"an image more": {home(public, word, ""), home(public+image("logo.png"), word, ""),
			"[[repo]] approved_image has 1 new or changed entry(s)"},
		"an image changed": {home(public+image("a.png"), word, ""), home(public+image("b.png"), word, ""),
			"[[repo]] approved_image has 1 new or changed entry(s)"},
		"a vault less": {home(public+source, word, ""), home(public, word, ""), "1 [[vault]] fewer"},
		"not registered": {home(public, word, project), home("version = 1\n", word, ""),
			"no longer registered: its project words list is not loaded"},
		"only stricter": {home(registered(repo, "private", "types = [\".csv\"]\n"), word, ""),
			home(public+"", both, project), ""},
	} {
		if strings.Contains(name, "vault") {
			refreshEmpty(t, c.old)
		}
		r := compareHomes(t, c.old, c.new, repo)
		if c.want == "" {
			r.want(t, name, 0)
			continue
		}
		r.want(t, name, 1, "repo 1 ("+filepath.Base(repo)+"): loosened: "+c.want)
		for _, value := range []string{otherWord, project, ".csv", "logo.png", "ledger", digest} {
			if strings.Contains(r.out, value) {
				t.Errorf("%s: the output repeats %q:\n%s", name, value, r.out)
			}
		}
	}
}

// refreshEmpty gives the vault "ledger" of home a fingerprint file without a
// value: what a refresh stores for none.
func refreshEmpty(t *testing.T, home string) {
	t.Helper()
	write(t, home, "vault/key", strings.Repeat("k", 32))
	write(t, home, "vault/ledger.fp", "privguard-vault 1\nrefreshed 2000-01-01T00:00:00Z\n")
}

// covers: A5
func TestCompareOldProgram(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, "b.txt", word+"\n")
	home := newHome(t, "version = 1\n", word+"\n")
	now := invoke(t, t.TempDir(), "", nil, "scan", "--home", home, repo)
	now.want(t, "scan", 1)
	old := func(mode, out string) result {
		source(t, mode, out, "")
		return invoke(t, t.TempDir(), "", nil, "compare", "--old-program", os.Args[0], "--home", home, repo)
	}
	summary := func(n int) string {
		return "privguard: refused, " + strconv.Itoa(n) + " finding(s). Each commit is judged on its own.\n"
	}
	lines := strings.SplitAfter(now.out, "\n")
	var found []string
	for _, l := range lines {
		if strings.HasSuffix(l, "]\n") {
			found = append(found, l)
		}
	}
	more := strings.Join(found, "") + "gone.txt:7: email [P2]\nfix: email is an address\n" + summary(len(found)+1)

	old("1", more).want(t, "a line less", 1, "repo 1 ("+filepath.Base(repo)+"): gone.txt:7: email [P2]: was refused, now not found")
	if r := old("1", now.out); r.code != 0 {
		t.Errorf("the same lines: %+v", r)
	}
	old("0", "").want(t, "the old program found nothing", 0)

	dir := t.TempDir()
	source(t, "0", "", "")
	invoke(t, dir, "", nil, "compare", "--old-program", os.Args[0], "--home", home, repo).want(t, "its arguments", 0)
	if got, want := readFile(t, filepath.Join(dir, sourceMarker)), "scan\n--home\n"+home+"\n"+repo; got != want {
		t.Errorf("the old program was started with %q, want %q", got, want)
	}

	for name, c := range map[string]struct{ mode, out string }{
		"another exit code":  {"2", ""},
		"an unknown line":    {"1", more + "something else\n"},
		"lines are cut off":  {"1", found[0]},
		"a wrong number":     {"1", found[0] + summary(2)},
		"findings at exit 0": {"0", more},
		"nothing at exit 1":  {"1", ""},
	} {
		old(c.mode, c.out).want(t, name, 2, "not checked")
	}
	invoke(t, t.TempDir(), "", nil, "compare", "--old-program", filepath.Join(t.TempDir(), "none"), "--home", home, repo).
		want(t, "no such program", 2)
	for _, args := range [][]string{
		{"--old-program", os.Args[0], "--old-home", home, repo},
		{"--old-program", os.Args[0], "--allow", "a.yaml", repo},
		{"--old-program", os.Args[0], "--old-allow", "a.yaml", repo},
	} {
		invoke(t, t.TempDir(), "", nil, append([]string{"compare", "--home", home}, args...)...).
			want(t, "both uses", 2, "usage")
	}
}

// covers: A6
func TestCompareFailureIsNotClean(t *testing.T) {
	t.Parallel()
	first, last := newRepo(t), newRepo(t)
	for _, repo := range []string{first, last} {
		commit(t, repo, "b.txt", otherWord+"\n")
	}
	plain := t.TempDir() // no git repository
	old := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	new := newHome(t, "version = 1\n", word+"\n")
	compareHomes(t, old, new, first, plain, last).want(t, "one of three cannot be checked", 2,
		"repo 1 ("+filepath.Base(first)+"): b.txt:1: owner-literal",
		"repo 3 ("+filepath.Base(last)+"): b.txt:1: owner-literal",
		"repo 2 ("+filepath.Base(plain)+"): not checked")
	compareHomes(t, old, newHome(t, "version = 9\n", word+"\n"), first).want(t, "the new side", 2, "not checked")
	compareHomes(t, newHome(t, "version = 1\nnope = 1\n", word+"\n"), new, first).want(t, "the old side", 2, "not checked")
}

// covers: A7
func TestCompareUnchangedOrStricter(t *testing.T) {
	repo := newRepo(t)
	commit(t, repo, "b.txt", word+" "+otherWord+"\n")
	commit(t, repo, "c.txt", otherWord+"\n"+email+"\n")
	less := newHome(t, "version = 1\n", word+"\n")
	more := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	twice := func(name, old, new string, code int) string {
		t.Helper()
		first := compareHomes(t, old, new, repo)
		first.want(t, name, code)
		for range 3 {
			if again := compareHomes(t, old, new, repo); again != first {
				t.Errorf("%s: not the same again:\n%+v\n%+v", name, first, again)
			}
		}
		return first.out
	}
	if out := twice("the same", more, more, 0); out != "" {
		t.Errorf("the same: %q", out)
	}
	// otherWord: a line of each file, at HEAD and in its commit.
	if out := twice("stricter", less, more, 0); out != "privguard compare: 4 hit(s) are refused now that were not before\n" {
		t.Errorf("stricter: %q", out)
	}
	twice("weaker", more, less, 1)

	// The same with an older program: its scan has one line less.
	now := invoke(t, t.TempDir(), "", nil, "scan", "--home", less, repo)
	now.want(t, "scan", 1)
	var found []string
	for _, l := range strings.SplitAfter(now.out, "\n") {
		if strings.HasSuffix(l, "]\n") {
			found = append(found, l)
		}
	}
	found = found[1:]
	source(t, "1", strings.Join(found, "")+"privguard: refused, "+strconv.Itoa(len(found))+" finding(s). Old.\n", "")
	r := invoke(t, t.TempDir(), "", nil, "compare", "--old-program", os.Args[0], "--home", less, repo)
	r.want(t, "a newer program that finds more", 0)
	if r.out != "privguard compare: 1 line(s) of scan are new\n" {
		t.Errorf("a newer program: %q", r.out)
	}
}

// fileStates is every file below the directories with its content and time.
func fileStates(t *testing.T, dirs ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			out[path] = info.Mode().String() + " " + info.ModTime().String()
			if d.Type().IsRegular() {
				out[path] += " " + readFile(t, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// covers: A8
func TestCompareHidesValuesAndWritesNothing(t *testing.T) {
	repo := filepath.Join(t.TempDir(), otherWord)
	write(t, repo, "a.txt", "one\n")
	git(t, repo, "init", "-q", "-b", "main")
	commit(t, repo, otherWord+".txt", otherWord+"\n"+email+"\n")
	git(t, repo, "tag", "-a", "-m", otherWord, otherWord)
	publish(t, repo)
	old := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	new := newHome(t, registered(repo, "private", ""), word+"\n")
	before := fileStates(t, repo, old, new)

	r := compareHomes(t, old, new, repo)
	r.want(t, "a word less", 1, "repo 1 (", "[redacted:owner-literal].txt:1: owner-literal", "[redacted:owner-literal].txt@",
		"path-owner-literal")
	missingHome := compareHomes(t, old, filepath.Join(t.TempDir(), otherWord), repo)
	missingHome.want(t, "no new config", 2)

	// An older program may mask less than this one.
	source(t, "1", otherWord+".txt@0123abcd:3: email [P2]\nprivguard: refused, 1 finding(s). Old.\n", "")
	program := invoke(t, t.TempDir(), "", nil, "compare", "--old-program", os.Args[0], "--home", old, repo)
	program.want(t, "an older program", 1, "[redacted:owner-literal].txt@0123abcd:3: email [P2]")

	for name, got := range map[string]result{"configs": r, "no config": missingHome, "program": program} {
		if strings.Contains(got.out+got.err, otherWord) {
			t.Errorf("%s: the output repeats a word:\n%s%s", name, got.out, got.err)
		}
	}
	if after := fileStates(t, repo, old, new); !maps.Equal(before, after) {
		t.Errorf("files were changed:\n%v\n%v", before, after)
	}
}

// A new file type that only the history holds is refused by scan and, in a
// private repository, only a reminder of check-push.
func TestCompareNewTypeBecomesReminder(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, "b.zz", "x\n")
	git(t, repo, "rm", "-q", "b.zz")
	git(t, repo, "commit", "-q", "-m", "work")
	compareHomes(t, newHome(t, registered(repo, "public", ""), word+"\n"),
		newHome(t, registered(repo, "private", ""), word+"\n"), repo).
		want(t, "now private", 1, "file-type-not-allowed [P3]: was refused, now only reminded (1 hit(s))")
}

// A file may be named like the label of a commit: its name is masked all the
// same, and the label of a real commit stays whole.
// covers: A8
func TestCompareHidesValuesAndWritesNothingInACommitLikeName(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, "commit:"+otherWord+".txt", otherWord+"\n")
	git(t, repo, "commit", "-q", "--allow-empty", "-m", otherWord)
	id := strings.TrimSpace(git(t, repo, "rev-parse", "HEAD"))
	old := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	new := newHome(t, "version = 1\n", word+"\n")

	r := compareHomes(t, old, new, repo)
	r.want(t, "a word less", 1, "commit:[redacted:owner-literal].txt:1: owner-literal",
		"commit:[redacted:owner-literal].txt@", "commit:"+id+" message:1: owner-literal")
	if strings.Contains(r.out+r.err, otherWord) {
		t.Errorf("the output repeats a word:\n%s%s", r.out, r.err)
	}
}
