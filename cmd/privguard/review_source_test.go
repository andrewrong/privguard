package main

import (
	"strings"
	"testing"
)

// Where the address of origin is taken from. It does not run in parallel: the
// case of a failing git changes PATH.
func TestReviewOriginSource(t *testing.T) {
	const own = "https://example.com/zqacct/zqtool.git"
	const line = "example.com/zqacct/zqtool"
	const replaced = "example.com/owner/zqtool"
	// sent reviews line and fails unless the model was given want for it.
	sent := func(t *testing.T, m model, line, want string) {
		t.Helper()
		commit(t, m.repo, "b.txt", line+"\n")
		m.review().want(t, "review", 0)
		if !strings.Contains(m.material(1), "\n1: "+want+"\n") {
			t.Errorf("the material lacks %q:\n%s", want, m.material(1))
		}
	}

	t.Run("an included file of the repository", func(t *testing.T) {
		m := newModel(t)
		write(t, m.repo, "shared.cfg", "[remote \"origin\"]\n\turl = "+own+"\n")
		git(t, m.repo, "config", "include.path", "../shared.cfg")
		sent(t, m, line, line)
	})
	t.Run("two addresses", func(t *testing.T) {
		m := newModel(t)
		git(t, m.repo, "config", "--add", "remote.origin.url", own)
		git(t, m.repo, "config", "--add", "remote.origin.url", "https://example.com/zqother/zqtool.git")
		const other = " and example.com/zqother/zqtool"
		sent(t, m, line+other, replaced+other)
	})
	t.Run("a slash in the host", func(t *testing.T) {
		m := newModel(t)
		git(t, m.repo, "config", "remote.origin.url", "git"+"@"+"example.com/zq:zqacct/zqtool")
		const both = "example.com/zq:zqacct/zqtool and example.com/zq/zqacct/zqtool"
		sent(t, m, both, both)
	})
	t.Run("git cannot read the config", func(t *testing.T) {
		m := newModel(t)
		git(t, m.repo, "config", "remote.origin.url", own)
		commit(t, m.repo, "b.txt", line+"\n")
		// Only the question for origin fails, with the status of a bad config.
		countGit(t, `case "$*" in *remote.origin.url) exit 128;; esac`+"\n")
		got := m.review()
		got.want(t, "review", 2, "not done", "read the address of origin")
		if m.calls() != 0 {
			t.Errorf("the model was called %d times", m.calls())
		}
	})
}
