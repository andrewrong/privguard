package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// commitAs makes a commit with the given addresses. Its message is of its own:
// equal commits of the same second would be one.
func (c *checkup) commitAs(dir, author, committer string) {
	c.t.Helper()
	c.made++
	other := *c.machine
	other.env = append(slices.Clone(c.env), "GIT_AUTHOR_EMAIL="+author, "GIT_COMMITTER_EMAIL="+committer)
	other.git(dir, "commit", "-q", "--allow-empty", "-m", fmt.Sprintf("work %d", c.made))
}

func TestDoctorForecastsIdentityBlocks(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.project("clean")
	reserved := "someone@example.com" // passes in a text, not as an identity

	// Published already, on a branch the local ones do not have.
	c.git(dir, "checkout", "-q", "-b", "old")
	c.commitAs(dir, email, email)
	c.git(dir, "push", "-q", "--no-verify", "origin", "old")
	c.git(dir, "checkout", "-q", "main")
	c.git(dir, "branch", "-q", "-D", "old")
	// On main: three that are refused and two that are not.
	c.commitAs(dir, email, noreply)
	c.commitAs(dir, noreply, email)
	c.commitAs(dir, email, reserved)
	c.commitAs(dir, noreply, noreply)
	c.commitAs(dir, noreply, "NoReply@github.com")

	// The same commits as check-push refuses.
	pushed := invoke(t, dir, pushLine(t, dir), nil, "check-push", "--home", c.home)
	refused := regexp.MustCompile(`commit:[0-9a-f]+`).FindAllString(pushed.out, -1)
	slices.Sort(refused)
	if n := len(slices.Compact(refused)); n != 3 {
		t.Fatalf("check-push refuses %d commits, want 3\n%s", n, pushed.out)
	}
	r := c.doctor()
	r.want(t, "not registered", 0)
	r.wantLine(t, "root 1: work", "hint:", "2 findings of author-email;")
	r.wantLine(t, "root 1: work", "hint:", "2 findings of committer-email;")
	r.wantNone(t, "root 1: clean", "commits")
	c.config(entry("demo", dir, "private"))
	r = c.doctor()
	r.want(t, "registered", 1)
	r.wantLine(t, "root 1: work", "problem:", "2 findings of author-email;")

	// Another branch is judged as well; a detached HEAD, a tag on it and a
	// detached work tree are on no branch.
	c.git(dir, "checkout", "-q", "-b", "side")
	c.commitAs(dir, email, email)
	c.git(dir, "checkout", "-q", "--detach", "main")
	c.commitAs(dir, email, email)
	c.git(dir, "tag", "kept")
	c.git(dir, "checkout", "-q", "main")
	tree := filepath.Join(c.src, "tree")
	c.git(dir, "worktree", "add", "-q", "--detach", tree)
	c.commitAs(tree, email, email)
	r = c.doctor()
	r.want(t, "other branches", 1)
	r.wantLine(t, "root 1: work", "problem:", "3 findings of author-email;")
	r.wantLine(t, "root 1: work", "problem:", "3 findings of committer-email;")

	// A repository without a commit has nothing to count.
	c.git(c.base, "init", "-q", filepath.Join(c.src, "new"))
	r = c.doctor()
	r.wantNone(t, "root 1: new", "unknown")
	r.wantNone(t, "root 1: new", "commits")

	// The address git would use next, here and in the other repositories.
	clean := "root 1: clean"
	r.wantNone(t, clean, "user.email")
	c.git(filepath.Join(c.src, "clean"), "config", "user.email", email)
	r = c.doctor()
	r.want(t, "a local address", 1)
	r.wantLine(t, clean, "hint:", "user.email", "not a noreply address")
	r.wantNone(t, "root 1: work", "user.email")
	c.config(entry("demo", filepath.Join(c.src, "clean"), "public"))
	c.doctor().wantLine(t, clean, "problem:", "user.email", "not a noreply address")
	c.git(filepath.Join(c.src, "clean"), "config", "--unset", "user.email")
	c.git(c.base, "config", "--global", "user.email", email)
	c.doctor().wantLine(t, clean, "problem:", "user.email", "not a noreply address")
	c.git(c.base, "config", "--global", "--unset", "user.email")
	c.doctor().wantLine(t, clean, "hint:", "user.email", "not set")
}
