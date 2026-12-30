package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
)

// countGit puts a git before the real one that notes every start, as
// "directory|GIT_DIR|arguments"; the result takes the notes made so far. The
// shell text before runs ahead of the real git. A test that uses it is not
// parallel: PATH is of the whole process.
func countGit(t *testing.T, before string) (taken func() []string) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script(t, filepath.Join(bin, "git"), "#!/bin/sh\n"+
		`printf '%s|%s|%s\n' "$PWD" "$GIT_DIR" "$(printf '%s' "$*" | tr '\n' ' ')" >>'`+log+"'\n"+
		before+"exec '"+real+"' \"$@\"\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() []string {
		t.Helper()
		data, err := os.ReadFile(log)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.RemoveAll(log); err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	}
}

// pushedRepo is a repository whose remote has its first commit, with n new
// commits of one file each.
func pushedRepo(t *testing.T, n int) string {
	t.Helper()
	repo := newRepo(t)
	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	for i := range n {
		commit(t, repo, "f"+strconv.Itoa(i)+".txt", "text\n")
	}
	return repo
}

// The push is checked as the installed hook does it, with GIT_DIR set, in a
// public repository: one that is private also reads its allow reasons.
//
// covers: A1
func TestCheckPushGitStarts(t *testing.T) {
	for _, c := range []struct{ commits, most int }{{1, 12}, {50, 160}} {
		t.Run(strconv.Itoa(c.commits), func(t *testing.T) {
			repo := pushedRepo(t, c.commits)
			home, line := newHome(t, registered(repo, "public", ""), word+"\n"), pushLine(t, repo)
			env := map[string]string{"GIT_DIR": filepath.Join(repo, ".git")}
			taken := countGit(t, "")
			invoke(t, repo, line, env, "check-push", "--home", home, "origin", "url").want(t, "push", 0)
			if got := taken(); len(got) > c.most {
				t.Errorf("git is started %d times, want at most %d:\n%s", len(got), c.most, strings.Join(got, "\n"))
			}
		})
	}
}

// covers: A2
func TestFakeReminderSkipsWalkWithoutFakes(t *testing.T) {
	repo := pushedRepo(t, 3)
	refs, err := privguard.ParsePushRefs(strings.NewReader(pushLine(t, repo)))
	if err != nil {
		t.Fatal(err)
	}
	taken := countGit(t, "")
	starts := func(check privguard.PushCheck) []string {
		t.Helper()
		if err := check.Check(t.Context(), repo, refs); err != nil {
			t.Fatal(err)
		}
		return taken()
	}
	without := starts(privguard.PushCheck{})
	with := starts(privguard.PushCheck{Warn: func(text string) { t.Errorf("reminded: %s", text) }})
	// What the reminder adds is what is left after the starts of the check.
	for _, start := range without {
		if i := slices.Index(with, start); i >= 0 {
			with = slices.Delete(with, i, i+1)
		}
	}
	if len(with) != 1 || !strings.Contains(with[0], " ls-tree ") {
		t.Errorf("the reminder starts git for more than the files of the tip:\n%s", strings.Join(with, "\n"))
	}
}

// locations are the queries among starts for where a repository is.
func locations(starts []string) []string {
	return slices.DeleteFunc(starts, func(s string) bool { return !strings.HasSuffix(s, "|rev-parse --git-common-dir") })
}

// repeated are the elements that are in list more than once.
func repeated(list []string) []string {
	var out []string
	sorted := slices.Sorted(slices.Values(list))
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			out = append(out, sorted[i])
		}
	}
	return out
}

// covers: A4
func TestRepositoryLocationIsAskedOnce(t *testing.T) {
	repo, other := pushedRepo(t, 1), newRepo(t)
	home := newHome(t, registered(repo, "private", "")+
		"[[repo]]\nname = \"other\"\npath = '"+other+"'\nvisibility = \"private\"\n"+
		"[doctor]\nroots = ['"+repo+"', '"+other+"']\n", word+"\n")
	line := pushLine(t, repo)
	taken := countGit(t, "")
	for _, c := range []struct {
		name, stdin string
		args        []string
	}{
		{"check-push", line, []string{"check-push", "--home", home, "origin", "url"}},
		{"scan", "", []string{"scan", "--home", home, repo}},
		{"doctor", "", []string{"doctor", "--home", home}},
	} {
		got := invoke(t, repo, c.stdin, nil, c.args...)
		if c.name != "doctor" {
			got.want(t, c.name, 0)
		}
		asked := locations(taken())
		if len(asked) < 2 {
			t.Errorf("%s: each of the two [[repo]] paths is to be asked: %q\n%s%s", c.name, asked, got.out, got.err)
		}
		if twice := repeated(asked); len(twice) > 0 {
			t.Errorf("%s: asked more than once:\n%s", c.name, strings.Join(twice, "\n"))
		}
	}
}

// A query for the location that fails is asked again, not remembered.
func TestFailedLocationQueryIsNotReused(t *testing.T) {
	repo := pushedRepo(t, 1)
	home, line := privateHome(t, repo), pushLine(t, repo)
	failed := filepath.Join(t.TempDir(), "failed")
	// The first query for a location fails, and every one while always exists.
	taken := countGit(t, `case "$*" in "rev-parse --git-common-dir")
	[ -e '`+failed+`.always' ] && exit 128
	[ -e '`+failed+`' ] || { : >'`+failed+`'; exit 128; }
esac
`)
	push := func() result {
		t.Helper()
		return invoke(t, repo, line, nil, "check-push", "--home", home, "origin", "url")
	}
	push().want(t, "failed once", 0)
	if asked := locations(taken()); len(asked) < 2 {
		t.Errorf("not asked again after the failure: %q", asked)
	}
	write(t, filepath.Dir(failed), "failed.always", "")
	push().want(t, "failing", 2, "not a git repository")
}

// scan lists the files of a commit once for each way it asks.
func TestScanListsACommitOnce(t *testing.T) {
	repo := pushedRepo(t, 1)
	home := privateHome(t, repo)
	taken := countGit(t, "")
	invoke(t, repo, "", nil, "scan", "--home", home, repo).want(t, "scan", 0)
	lists := slices.DeleteFunc(taken(), func(s string) bool { return !strings.Contains(s, " ls-tree ") })
	if twice := repeated(lists); len(lists) == 0 || len(twice) > 0 {
		t.Errorf("listed more than once:\n%s", strings.Join(twice, "\n"))
	}
}
