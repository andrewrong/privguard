package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckPushHonoursGitDir: the work tree of the pushed repository lies
// inside another, private repository, and only GIT_DIR names the pushed one.
func TestCheckPushHonoursGitDir(t *testing.T) {
	// covers: A7
	t.Parallel()
	allow := "reasons:\n  - id: sample\n    why: test\n"
	marked := email + " gitleaks" + ":allow privguard" + ":allow sample\n"

	outer := newRepo(t)
	base := t.TempDir()
	gitDir, tree := filepath.Join(base, "inner.git"), filepath.Join(outer, "inner")
	inner := func(args ...string) string {
		t.Helper()
		return git(t, tree, append([]string{"--git-dir=" + gitDir, "--work-tree=" + tree}, args...)...)
	}
	write(t, tree, ".privguard/allow.yaml", allow)
	inner("init", "-q", "-b", "main")
	inner("add", "-A")
	inner("commit", "-q", "-m", "first")
	inner("update-ref", "refs/remotes/origin/main", "HEAD")
	write(t, tree, "b.txt", marked)
	inner("add", "-A")
	inner("commit", "-q", "-m", "second")
	line := "refs/heads/main " + inner("rev-parse", "main") + " refs/heads/main " + strings.Repeat("0", 40) + "\n"
	push := func(home, dir string) result {
		t.Helper()
		return invoke(t, tree, line, map[string]string{"GIT_DIR": dir}, "check-push", "--home", home, "origin", "url")
	}

	outerPrivate := newHome(t, registered(outer, "private", ""), word+"\n")
	push(outerPrivate, gitDir).want(t, "the registration of the outer repository", 1, "b.txt@", "email [P2]")
	relative, err := filepath.Rel(tree, gitDir)
	if err != nil {
		t.Fatal(err)
	}
	push(outerPrivate, relative).want(t, "a relative GIT_DIR", 1, "b.txt@", "email [P2]")

	innerPrivate := newHome(t, registered(gitDir, "private", ""), word+"\n")
	push(innerPrivate, gitDir).want(t, "its own registration and markers", 0)
	write(t, innerPrivate, "words/demo.txt", "second\n")
	push(innerPrivate, gitDir).want(t, "its own words list", 1, "owner-literal")

	push(outerPrivate, filepath.Join(base, "none")).want(t, "GIT_DIR names no repository", 2, "not a git repository")
	invoke(t, tree, pushLine(t, outer), nil, "check-push", "--home", outerPrivate).want(t, "no GIT_DIR: the current directory", 0)
}

// TestInstalledHookInRepositoryOfAnotherOwner: git trusts such a repository
// only through safe.directory of the global configuration, which privguard does
// not read. The hook tells it the repository git has accepted.
func TestInstalledHookInRepositoryOfAnotherOwner(t *testing.T) {
	// covers: A7
	t.Parallel()
	m := newMachine(t)
	m.enable()
	repo := m.repo("work")
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	// A git that takes every repository for that of another owner.
	bin := filepath.Join(m.base, "owner")
	m.script(filepath.Join(bin, "git"), "#!/bin/sh\nGIT_TEST_ASSUME_DIFFERENT_OWNER=1 exec '"+real+"' \"$@\"\n")
	// The hook is started directly: git would put its own directory before bin.
	m.env = append(m.env, "PATH="+bin+":"+os.Getenv("PATH"), "HOOK="+filepath.Join(m.dist, "pre-push"))
	hook := func() result {
		t.Helper()
		line := "refs/heads/main " + git(t, repo, "rev-parse", "HEAD") + " refs/heads/main " + noID
		return m.run(repo, "sh", "-c", `printf '%s\n' '`+line+`' | "$HOOK" origin url`)
	}
	if r := m.run(repo, filepath.Join(bin, "git"), "status"); r.code == 0 {
		t.Skip("this git cannot simulate another owner")
	}
	hook().want(t, "not trusted", 1, "push refused")

	m.git(m.base, "config", "--global", "safe.directory", "*")
	hook().want(t, "trusted, clean", 0)
	write(t, repo, "b.txt", email+"\n")
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "work")
	hook().want(t, "trusted, a finding", 1, "email [P2]")
}
