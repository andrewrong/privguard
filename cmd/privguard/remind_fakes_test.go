package main

import (
	"strings"
	"testing"
)

// The reminder of fake data over several pushed branches and a merge: a changed
// data file or manifest is reminded of, one the remote already has is not.
func TestFakeReminderAcrossBranchesAndMerges(t *testing.T) {
	t.Parallel()
	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	write(t, repo, "old.fake.json", "{}\n")
	write(t, repo, "merged.fake.json", "{}\n")
	commit(t, repo, "b.txt", "base\n")
	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")

	git(t, repo, "checkout", "-q", "-b", "side")
	commit(t, repo, "side.fake.jsonl", "{}\n")
	git(t, repo, "checkout", "-q", "-b", "plain", "main")
	commit(t, repo, "c.txt", "plain\n")
	git(t, repo, "checkout", "-q", "main")
	commit(t, repo, "d.txt", "main\n")
	// Only the merge itself changes merged.fake.json: both parents hold the old one.
	git(t, repo, "merge", "-q", "--no-ff", "--no-commit", "plain")
	commit(t, repo, "merged.fake.json", "[]\n")

	var lines string
	for _, branch := range []string{"main", "side", "plain"} {
		lines += "refs/heads/" + branch + " " + git(t, repo, "rev-parse", branch) +
			" refs/heads/" + branch + " " + strings.Repeat("0", 40) + "\n"
	}
	got := invoke(t, repo, lines, nil, "check-push", "--home", home, "origin", "url")
	got.want(t, "push", 0, "fake data does not match its manifest",
		"merged.fake.json: the manifest is missing\n", "side.fake.jsonl: the manifest is missing\n")
	if strings.Contains(got.err, "old.fake.json") {
		t.Errorf("a file the remote has is reminded of:\n%s", got.err)
	}
}
