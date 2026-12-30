package main

import (
	"os"
	"path/filepath"
	"testing"
)

const noRoots = "config.toml names no roots"

// covers: A6
func TestDoctorChecksGlobalHookWithoutRoots(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	write(t, c.home, "config.toml", "version = 1\n")
	run := func(name string, texts ...string) {
		t.Helper()
		r := c.doctor()
		r.want(t, name, 2, noRoots, "not checked")
		r.wantLine(t, "global hooks", texts...)
	}
	run("not set", "problem:", "core.hooksPath is not set")
	c.enable()
	run("installed", checked)

	hook := filepath.Join(c.dist, "pre-push")
	text := read(t, c.dist, "pre-push")
	if err := os.WriteFile(hook, []byte(text+"exit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	run("changed", "problem:", "was changed")
	if err := os.WriteFile(hook, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hook, 0o600); err != nil {
		t.Fatal(err)
	}
	run("not executable", "problem:", "not executable")
	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}
	run("no pre-push", "problem:", "no pre-push")
	c.git(c.base, "config", "--global", "core.hooksPath", filepath.Join(c.base, "none"))
	run("no directory", "problem:", "no pre-push")
}

// covers: A7
func TestDoctorReportsMissingProjectTerms(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	write(t, c.home, "words/global.txt", word+"\n")
	const section = "config directory"
	optional := entry("demo", dir, "private")
	required := optional + requireTerms

	c.config(optional)
	r := c.doctor()
	r.want(t, "optional and missing", 0, "0 problems, 0 unknown, 1 hint")
	r.wantLine(t, section, "hint:", `"demo"`, "words/demo.txt", "missing")

	c.config(required)
	r = c.doctor()
	r.want(t, "required and missing", 1, "1 problem")
	r.wantLine(t, section, "problem:", `"demo"`, "require_terms", "is missing")

	write(t, c.home, "words/demo.txt", "# none\n")
	r = c.doctor()
	r.want(t, "required and empty", 1)
	r.wantLine(t, section, "problem:", `"demo"`, "require_terms", "has no word")

	write(t, c.home, "words/demo.txt", word+"\n")
	c.doctor().want(t, "required and filled", 0, "0 problems, 0 unknown, 0 hints")

	gone := filepath.Join(c.base, "gone")
	c.config(required + entry("moved", gone, "private") + requireTerms)
	write(t, c.home, "words/moved.txt", word+"\n")
	r = c.doctor()
	r.want(t, "required and dead path", 1, "1 problem")
	r.wantLine(t, section, "problem:", `"moved"`, "repo.path", "require_terms")

	// Without roots the entries are still looked at.
	write(t, c.home, "config.toml", "version = 1\n"+required+entry("moved", gone, "private")+requireTerms+
		entry("other", dir+"-none", "private"))
	if err := os.Remove(filepath.Join(c.home, "words", "demo.txt")); err != nil {
		t.Fatal(err)
	}
	r = c.doctor()
	r.want(t, "no roots", 2, noRoots)
	r.wantLine(t, section, "problem:", `"demo"`, "is missing")
	r.wantLine(t, section, "problem:", `"moved"`, "repo.path")
	r.wantLine(t, section, "hint:", `"other"`, "words/other.txt", "missing")
}
