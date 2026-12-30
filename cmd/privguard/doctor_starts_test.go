package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every repository is registered and has an unpushed commit, so each one has
// the registrations read again for its forecast. Not parallel: see countGit.
func TestDoctorGitStartsGrowLinearly(t *testing.T) {
	starts := func(t *testing.T, repositories int) int {
		t.Helper()
		c := newCheckup(t)
		c.enable()
		var entries strings.Builder
		for i := range repositories {
			name := "p" + strconv.Itoa(i)
			dir := c.project(name)
			c.commit(dir, "b.txt", "to "+email+"\n")
			entries.WriteString(entry(name, dir, "private"))
		}
		c.config(entries.String())
		taken := countGit(t, "")
		r := c.doctor()
		r.want(t, "doctor", 1)
		for i := range repositories {
			r.wantLine(t, "root 1: p"+strconv.Itoa(i), "1 finding of email;")
		}
		got := taken()
		// Once for each registered path and once for each repository found.
		asked := locations(append([]string(nil), got...))
		if twice := repeated(asked); len(asked) != 2*repositories || len(twice) > 0 {
			t.Errorf("%d locations asked, want %d, repeated:\n%s", len(asked), 2*repositories, strings.Join(twice, "\n"))
		}
		return len(got)
	}
	one, ten := starts(t, 1), starts(t, 10)
	if ten > 230 || ten > 10*one {
		t.Errorf("git is started %d times for 10 repositories and %d times for 1; want at most 230 and %d", ten, one, 10*one)
	}
}

func TestDoctorFailedPathStaysIsolated(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	first, second := c.project("first"), c.project("second")
	for _, dir := range []string{first, second} {
		c.commit(dir, "b.txt", "to "+email+"\n")
	}
	good := entry("one", first, "private") + entry("two", second, "public")
	c.config(good)
	alone := c.doctor()
	// A directory git says is no repository, and one that is not there.
	plain := filepath.Join(c.base, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	c.config(entry("plain", plain, "private") + entry("gone", filepath.Join(c.base, "gone"), "private") + good)
	r := c.doctor()
	r.want(t, "with dead paths", alone.code)
	for _, name := range []string{"plain", "gone"} {
		r.wantLine(t, "config directory", "hint:", `[[repo]] "`+name+`"`, "leads to no git repository")
	}
	for _, title := range []string{"root 1: first", "root 1: second"} {
		if got, want := r.section(t, title), alone.section(t, title); got != want {
			t.Errorf("%s: with dead paths:\n%s\nwithout:\n%s", title, got, want)
		}
	}
}
