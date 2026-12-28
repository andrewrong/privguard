package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const unprotected = "problem: NOT PROTECTED: "

// wantUnprotected fails when the section title has no line that starts with
// NOT PROTECTED and has every one of texts.
func (r result) wantUnprotected(t *testing.T, title string, texts ...string) {
	t.Helper()
	section := r.section(t, title)
	for _, l := range strings.Split(section, "\n") {
		rest, ok := strings.CutPrefix(l, "  "+unprotected)
		for _, s := range texts {
			ok = ok && strings.Contains(rest, s)
		}
		if ok {
			return
		}
	}
	t.Errorf("%s: no NOT PROTECTED line with %q in:\n%s", title, texts, section)
}

// installed is the pre-push that install wrote.
func (c *checkup) installed() string {
	c.t.Helper()
	text, err := os.ReadFile(filepath.Join(c.dist, "pre-push"))
	if err != nil {
		c.t.Fatal(err)
	}
	return string(text)
}

func (c *checkup) chmod(path string, mode os.FileMode) {
	c.t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		c.t.Fatal(err)
	}
}

func TestDoctorNotProtectedNamesCauseAndFix(t *testing.T) {
	// covers: A1
	t.Parallel()
	c := newCheckup(t)
	c.project("work")
	const work = "root 1: work"
	check := func(name, cause, fix string) {
		t.Helper()
		r := c.doctor()
		r.want(t, name, 1)
		r.wantUnprotected(t, work, cause, "fix: ", fix)
	}
	check("never enabled", "no pre-push", "privguard install")

	c.enable()
	hook := filepath.Join(c.dist, "pre-push")
	text := c.installed()
	c.chmod(hook, 0o600)
	check("not executable", "not executable", "privguard install")
	write(t, c.dist, "pre-push", text+"exit 0\n")
	check("changed and not executable", "not executable", "privguard install")

	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}
	check("removed", "no pre-push", "privguard install")
	c.script(hook, "#!/bin/sh\nexit 0\n")
	check("written by hand", "not written by privguard install", "privguard install")

	for name, dir := range map[string]string{"no such directory": filepath.Join(c.base, "none"), "null": os.DevNull} {
		c.git(c.base, "config", "--global", "core.hooksPath", dir)
		check(name, "no pre-push", "privguard install")
	}
}

// doctor does not judge whether a change does harm.
func TestDoctorChangedHookMayNotBeProtected(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.project("work")
	c.script(filepath.Join(c.dist, "pre-push"), c.installed()+"exit 0\n")
	r := c.doctor()
	r.want(t, "changed", 1)
	r.wantLine(t, "root 1: work", "problem:", "was changed, or is of another version",
		"may not be protected", "privguard install")
	r.wantNone(t, "root 1: work", "NOT PROTECTED")
}

func TestDoctorNotProtectedByLocalHooksPath(t *testing.T) {
	// covers: A2
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.project("other")
	own := filepath.Join(c.base, "ownhooks")
	c.git(dir, "config", "core.hooksPath", own)
	check := func(name, cause string) {
		t.Helper()
		r := c.doctor()
		r.want(t, name, 1)
		r.wantUnprotected(t, "root 1: work", "repository setting core.hooksPath goes before the global one",
			cause, "git config --show-origin core.hooksPath")
		r.wantNone(t, "root 1: work", "ownhooks")
		r.wantNone(t, "root 1: work", "worktree")
		r.wantLine(t, "root 1: other", checked)
	}
	check("no pre-push", "no pre-push")
	c.script(filepath.Join(own, "pre-push"), "#!/bin/sh\nexit 0\n")
	check("another pre-push", "not written by privguard install")
}

func TestDoctorNotProtectedByWorktreeHooksPath(t *testing.T) {
	// covers: A2
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.git(dir, "config", "extensions.worktreeConfig", "true")
	c.git(dir, "worktree", "add", "-q", "-b", "side", filepath.Join(c.src, "tree"))
	c.git(filepath.Join(c.src, "tree"), "config", "--worktree", "core.hooksPath", "ownhooks")
	r := c.doctor()
	r.want(t, "a work tree with its own hooksPath", 1)
	r.wantUnprotected(t, "root 1: work", "in root 1: tree", "worktree setting core.hooksPath goes before the global one",
		"no pre-push", "git config --show-origin core.hooksPath", "--worktree --unset")
	r.wantNone(t, "root 1: work", "ownhooks")
	r.wantNone(t, "root 1: work", "repository setting")
}

// Such a pre-push refuses every push: nothing goes out unchecked.
func TestDoctorRefusedIsNotUnprotected(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.project("work")
	text := c.installed()
	for name, lost := range map[string]struct{ old, new string }{
		"program":          {"/bin/privguard", "/bin/gone"},
		"config directory": {"/config'", "/gone'"},
	} {
		c.script(filepath.Join(c.dist, "pre-push"), strings.Replace(text, lost.old, lost.new, 1))
		r := c.doctor()
		r.want(t, name, 1)
		r.wantLine(t, "root 1: work", "problem:", "every push is refused", name)
		r.wantNone(t, "root 1: work", "NOT PROTECTED")
		if strings.Contains(r.out, "not protected") {
			t.Errorf("%s: counted as not protected:\n%s", name, r.out)
		}
	}
}

func TestDoctorReportsMissingForwarder(t *testing.T) {
	// covers: A4
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.project("work")
	const work = "root 1: work"
	if err := os.Remove(filepath.Join(c.dist, "pre-commit")); err != nil {
		t.Fatal(err)
	}
	r := c.doctor()
	r.want(t, "a missing forwarder", 1, "1 problem,")
	r.wantLine(t, work, "problem:", "pre-commit", "do not run", "privguard install")
	r.wantLine(t, work, checked)
	r.wantNone(t, work, "NOT PROTECTED")

	c.chmod(filepath.Join(c.dist, "commit-msg"), 0o600)
	r = c.doctor()
	r.want(t, "and one that is not executable", 1, "1 problem,")
	r.wantLine(t, work, "problem:", "pre-commit, commit-msg")

	// A directory that install did not write has no forwarders to lose.
	c.script(filepath.Join(c.dist, "pre-push"), "#!/bin/sh\nexit 0\n")
	c.doctor().wantNone(t, work, "commit-msg")
}

func TestDoctorReportsGlobalWithoutRepos(t *testing.T) {
	// covers: A5
	t.Parallel()
	c := newCheckup(t)
	const global = "global hooks"
	r := c.doctor()
	r.want(t, "not set", 1, "1 problem,")
	r.wantUnprotected(t, global, "core.hooksPath is not set", "fix: ", "privguard install")
	if strings.Contains(r.out, "repository not protected") || strings.Contains(r.out, "repositories not protected") {
		t.Errorf("no repository was found:\n%s", r.out)
	}

	// The directory of doctor being a repository does not count as the global setting.
	c.git(c.base, "init", "-q")
	c.enable()
	c.git(c.base, "config", "core.hooksPath", "none")
	r = c.doctor()
	r.want(t, "enabled", 0)
	r.wantLine(t, global, checked)

	if err := os.Remove(filepath.Join(c.dist, "pre-push")); err != nil {
		t.Fatal(err)
	}
	r = c.doctor()
	r.want(t, "no pre-push", 1)
	r.wantUnprotected(t, global, "no pre-push", "fix: ")
	r.wantNone(t, global, c.dist)

	c.git(c.base, "config", "--global", "core.hooksPath", "relative")
	c.doctor().want(t, "a relative directory", 4, "relative")
}

func TestDoctorSummaryCountsUnprotected(t *testing.T) {
	// covers: A6
	t.Parallel()
	c := newCheckup(t)
	dir := c.project("work")
	c.git(dir, "config", "extensions.worktreeConfig", "true")
	c.git(dir, "worktree", "add", "-q", "-b", "side", filepath.Join(c.src, "tree"))
	c.project("other")
	// A repository counts once, however many of its directories are open.
	c.doctor().want(t, "two repositories", 1, "2 problems,", ", 2 repositories not protected;")

	c.enable()
	c.git(filepath.Join(c.src, "tree"), "config", "--worktree", "core.hooksPath", "none")
	c.doctor().want(t, "a work tree", 1, ", 1 repository not protected;")

	c.git(filepath.Join(c.src, "tree"), "config", "--worktree", "--unset", "core.hooksPath")
	r := c.doctor()
	r.want(t, "all protected", 0)
	if strings.Contains(r.out, "not protected") {
		t.Errorf("all protected:\n%s", r.out)
	}
}
