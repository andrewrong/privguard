package main

import (
	"path/filepath"
	"testing"
)

// What keeps the exam from being taken is exit 2, not a failed exam.
func TestSelftestCannotRun(t *testing.T) {
	dir := t.TempDir()
	invoke(t, dir, "", nil, "selftest", "extra").want(t, "an argument", 2, "usage")
	invoke(t, dir, "", nil, "selftest", "--nope").want(t, "an unknown flag", 2, "usage")
	t.Run("no temporary directory", func(t *testing.T) {
		t.Setenv("TMPDIR", filepath.Join(dir, "none"))
		invoke(t, dir, "", nil, "selftest").want(t, "temporary directory", 2, "not run", "temporary directory")
	})
	t.Run("no git", func(t *testing.T) {
		t.Setenv("PATH", dir)
		invoke(t, dir, "", nil, "selftest").want(t, "no git", 2, "not run", "git is not installed")
	})
}
