package coverage_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// countGit puts a git in front of PATH that notes each of its starts, and
// returns how many there were so far.
func countGit(t *testing.T) func() int {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "starts")
	script := fmt.Sprintf("#!/bin/sh\necho x >>'%s'\nexec '%s' \"$@\"\n", log, real)
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() int {
		raw, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.Count(string(raw), "x")
	}
}

// The count is through PATH, so the test does not run beside others.
//
// covers: A7
func TestCoverageGitStarts(t *testing.T) {
	starts := countGit(t)
	// One case for every way out that needs a repository, and n for the ways
	// out that take files and pull request texts.
	count := func(n int) int {
		cases := []string{oneCase("repo", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "branch, push, gate, review", "blocked")}
		for i := range n {
			cases = append(cases, oneCase(fmt.Sprintf("word-%d", i), "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file, pr", "blocked"))
		}
		before := starts()
		r := run(t, files(cases...), coverage.RealChecks())
		got(t, r)
		if len(r.Items) != 2*(4+2*n) {
			t.Fatalf("%d items for %d cases", len(r.Items), n)
		}
		return starts() - before
	}
	few, many := count(4), count(8)
	if few == 0 || few != many {
		t.Errorf("git starts: %d for 4 cases, %d for 8", few, many)
	}
}

// Branch, push, gate and review cases share one repository for each way out and
// setting. privguard itself still starts git for what it is given, whether the
// cases are merged or not: once for each file of a pushed or gated commit
// (cat-file, commitdiff.go), twice for each ref of a push (cat-file -t,
// push.go, and ls-tree of its tip), and for a review not at all. Anything above
// that, such as a repository for each case, is a failure here.
func TestCoverageGitStartsRepoExits(t *testing.T) {
	starts := countGit(t)
	for exit, perCase := range map[string]int{
		coverage.ExitBranch: 2, coverage.ExitPush: 1, coverage.ExitGate: 1, coverage.ExitReview: 0,
	} {
		count := func(n int) int {
			var cases []string
			for i := range n {
				cases = append(cases, oneCase(fmt.Sprintf("word-%d", i), "contact", `["zq", "vx"]`, `["zq", "vx"]`, exit, "blocked"))
			}
			before := starts()
			got(t, run(t, files(cases...), coverage.RealChecks()))
			return starts() - before
		}
		const few, many, settingsRun = 2, 8, 2 // live and full
		one, other := count(few), count(many)
		if want := perCase * (many - few) * settingsRun; one == 0 || other-one != want {
			t.Errorf("%s: %d git starts for %d cases, %d for %d, want %d more", exit, one, few, other, many, want)
		}
	}
}
