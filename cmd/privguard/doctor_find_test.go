package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDoctorFindsRepositories(t *testing.T) {
	// covers: A2
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	outer := c.project("outer")
	c.git(outer, "worktree", "add", "-q", "-b", "side", filepath.Join(c.src, "a tree"))
	c.git(outer, "worktree", "add", "-q", "--detach", filepath.Join(outer, "trees/b"))
	c.project("outer/deep/nested")
	part := filepath.Join(c.base, "remotes", "part.git")
	c.git(c.base, "clone", "-q", "--bare", outer, part)
	c.git(outer, "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", part, "part")
	c.git(outer, "commit", "-q", "-m", "work")
	c.git(outer, "push", "-q", "--no-verify", "origin", "main")
	bare := filepath.Join(c.src, "store", "bare.git")
	c.git(c.base, "clone", "-q", "--bare", outer, bare)
	c.git(bare, "worktree", "add", "-q", filepath.Join(bare, "tree"), "main")

	// Not to be found: what a package manager or git keeps, and a link.
	c.project("outer/node_modules/package")
	outside := filepath.Join(c.base, "outside")
	c.git(c.base, "init", "-q", outside)
	if err := os.Symlink(outside, filepath.Join(c.src, "link")); err != nil {
		t.Fatal(err)
	}

	r := c.doctor()
	r.want(t, "all kinds", 0)
	want := []string{"root 1: outer", "root 1: outer/deep/nested", "root 1: outer/part", "root 1: store/bare.git"}
	if got := r.titles(); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q\n%s", got, want, r.out)
	}
	r.wantLine(t, "root 1: outer", "found in 3 directories")
	r.wantLine(t, "root 1: store/bare.git", "found in 2 directories")

	// Overlapping roots: nothing is found twice.
	write(t, c.home, "config.toml", "version = 1\n[doctor]\nroots = ['''"+outer+"''', '''"+c.src+"''', '''"+c.src+"''']\n")
	r = c.doctor()
	r.want(t, "overlapping roots", 0)
	want = []string{"root 1: .", "root 1: deep/nested", "root 1: part", "root 2: store/bare.git"}
	if got := r.titles(); !slices.Equal(got, want) {
		t.Errorf("overlapping roots: found %q, want %q", got, want)
	}

	// Only the work tree with another result is told apart.
	c.config("")
	c.git(outer, "config", "extensions.worktreeConfig", "true")
	c.git(filepath.Join(c.src, "a tree"), "config", "--worktree", "core.hooksPath", "none")
	r = c.doctor()
	r.want(t, "a work tree with other hooks", 1)
	r.wantLine(t, "root 1: outer", checked)
	r.wantLine(t, "root 1: outer", "problem:", "root 1: a tree", "NOT PROTECTED")
	r.wantNone(t, "root 1: outer", "trees/b")
}

func TestDoctorReportsExcluded(t *testing.T) {
	// covers: A3
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.project("work")
	c.project("work/node_modules/package")
	c.project("work/vendor/nested")
	c.project("clones/one")
	clones, link := filepath.Join(c.src, "clones"), filepath.Join(c.base, "link")
	if err := os.Symlink(clones, link); err != nil {
		t.Fatal(err)
	}
	with := func(roots string, exclude ...string) result {
		t.Helper()
		write(t, c.home, "config.toml", "version = 1\n[doctor]\nroots = ["+roots+"]\nexclude = ['''"+
			strings.Join(exclude, "''', '''")+"''']\n")
		return c.doctor()
	}
	src := "'''" + c.src + "'''"
	for name, path := range map[string]string{
		"by its path":             clones,
		"written in another way":  c.src + "/work/../clones/",
		"through a symbolic link": link,
	} {
		r := with(src, path, filepath.Join(c.src, "work", "vendor"), filepath.Join(c.base, "none"))
		r.want(t, name, 0, "2 excluded directories", "2 skipped directories (.git, node_modules)")
		if got := r.titles(); !slices.Equal(got, []string{"root 1: work"}) {
			t.Errorf("%s: found %q", name, got)
		}
	}
	r := with(src+", '''"+filepath.Join(clones, "one")+"'''", clones)
	r.want(t, "a root below an excluded directory", 0, "2 excluded directories")
	if got := r.titles(); slices.Contains(got, "root 2: .") || slices.Contains(got, "root 1: clones/one") {
		t.Errorf("an excluded directory was entered: %q", got)
	}
	with(src).want(t, "an exclude that is no path", 2, "exclude", "absolute")
}

// A name must not be able to look like a line of the report, or hide a word
// behind the quoting.
func TestDoctorFindsRepositoriesWithOddNames(t *testing.T) {
	// covers: A2
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	for _, name := range []string{"one\nroot 1: two", "bell\a", "line\n" + word} {
		c.git(c.base, "init", "-q", filepath.Join(c.src, name))
	}
	r := c.doctor()
	r.want(t, "odd names", 0)
	want := []string{`"root 1: bell\a"`, `"root 1: line\n[redacted:owner-literal]"`, `"root 1: one\nroot 1: two"`}
	if got := r.titles(); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
}
