package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The helpers that make a repository; each returns the work tree and, when it
// has one, the remote. They are made ready before anything is measured.
func templateHelpers(t *testing.T) map[string]func() (dir, remote string) {
	t.Helper()
	m, c := newMachine(t), newCheckup(t)
	made := 0
	name := func() string {
		made++
		return "r" + string(rune('a'+made))
	}
	return map[string]func() (string, string){
		"newRepo": func() (string, string) { return newRepo(t), "" },
		"machine.repo": func() (string, string) {
			dir := m.repo(name())
			return dir, dir + ".git"
		},
		"checkup.project": func() (string, string) {
			n := name()
			return c.project(n), filepath.Join(c.base, "remotes", n+".git")
		},
	}
}

// Not parallel: no other test may start git while the starts are counted.
// The bound is none at all; whoever raises it says why here.
func TestTemplateRepositoryNeedsNoGit(t *testing.T) {
	// covers: A1
	for helper, take := range templateHelpers(t) {
		take()
		before := repos.Starts()
		take()
		if n := repos.Starts() - before; n != 0 {
			t.Errorf("%s: a repository from the template starts git %d times, want 0", helper, n)
		}
	}
}

func TestTemplateRepositoryMatchesFreshOne(t *testing.T) {
	// covers: A1
	t.Parallel()
	same := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n%s\nwant, as built from scratch:\n%s", what, got, want)
		}
	}
	describe := func(dir, remote string) (string, string) {
		t.Helper()
		roots := []string{dir, "DIR"}
		if remote != "" {
			roots = []string{remote, "REMOTE", dir, "DIR"}
		}
		of := repos.Describe(t, dir, gitEnv(), roots...)
		if remote == "" {
			return of, ""
		}
		return of, repos.Describe(t, remote, gitEnv(), roots...)
	}

	fresh := t.TempDir()
	git(t, fresh, "init", "-q", "-b", "main")
	commit(t, fresh, "a.txt", "one\n")
	got, _ := describe(newRepo(t), "")
	want, _ := describe(fresh, "")
	same("newRepo", got, want)

	m := newMachine(t)
	dir := filepath.Join(m.base, "fresh")
	m.git(m.base, "init", "-q", "-b", "main", dir)
	m.git(m.base, "init", "-q", "--bare", dir+".git")
	m.git(dir, "remote", "add", "origin", dir+".git")
	m.commit(dir, "a.txt", "one\n")
	wantDir, wantRemote := describe(dir, dir+".git")
	taken := m.repo("taken")
	gotDir, gotRemote := describe(taken, taken+".git")
	same("machine.repo", gotDir, wantDir)
	same("the remote of machine.repo", gotRemote, wantRemote)

	c := newCheckup(t)
	dir, remote := filepath.Join(c.src, "fresh"), filepath.Join(c.base, "remotes", "fresh.git")
	c.git(c.base, "init", "-q", "-b", "main", dir)
	c.git(c.base, "init", "-q", "--bare", remote)
	c.git(dir, "remote", "add", "origin", remote)
	c.commit(dir, "a.txt", "one\n")
	c.git(dir, "push", "-q", "--no-verify", "origin", "main")
	wantDir, wantRemote = describe(dir, remote)
	gotDir, gotRemote = describe(c.project("taken"), filepath.Join(c.base, "remotes", "taken.git"))
	same("checkup.project", gotDir, wantDir)
	same("the remote of checkup.project", gotRemote, wantRemote)
}

func TestTemplateRepositoriesAreIndependent(t *testing.T) {
	// covers: A2
	t.Parallel()
	for helper, take := range templateHelpers(t) {
		changed, changedRemote := take()
		other, otherRemote := take()
		describe := func() string {
			t.Helper()
			d := repos.Describe(t, other, gitEnv())
			if otherRemote != "" {
				d += repos.Describe(t, otherRemote, gitEnv())
			}
			return d
		}
		before := describe()
		commit(t, changed, "b.txt", "two\n")
		write(t, changed, "a.txt", "changed\n")
		git(t, changed, "config", "core.abbrev", "12")
		git(t, changed, "tag", "moved")
		if changedRemote != "" {
			git(t, changed, "push", "-q", "--no-verify", "origin", "main")
		}
		if after := describe(); after != before {
			t.Errorf("%s: changing one repository changed another:\n%s\nwas:\n%s", helper, after, before)
		}
		if _, err := os.Stat(filepath.Join(other, "b.txt")); err == nil {
			t.Errorf("%s: a file of one repository is in another", helper)
		}
	}
}
