package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSetupGitRunsNoMaintenance commits and pushes with the git of the helpers
// and reads in the trace of git what it started, at both ends.
func TestSetupGitRunsNoMaintenance(t *testing.T) {
	// covers: A4
	t.Parallel()
	log := filepath.Join(t.TempDir(), "trace")
	trace := "GIT_TRACE=" + log
	m := newMachine(t)
	repo := m.repo("work")
	m.env = append(m.env, trace)
	for _, setting := range []string{"maintenance.auto", "gc.auto"} {
		want := map[string]string{"maintenance.auto": "false", "gc.auto": "0"}[setting]
		if got := m.git(repo, "config", "--get", setting); got != want {
			t.Errorf("%s of a machine = %q, want %q", setting, got, want)
		}
		if got := git(t, repo, "config", "--get", setting); got != want {
			t.Errorf("%s = %q, want %q", setting, got, want)
		}
	}
	m.commit(repo, "b.txt", "two\n")
	m.git(repo, "push", "-q", "origin", "main")

	other := newRepo(t)
	write(t, other, "b.txt", "two\n")
	git(t, other, "add", "-A")
	cmd := repos.Command(other, append(gitEnv(), trace), "commit", "-q", "-m", "work")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}

	traced, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(traced), "receive-pack") {
		t.Fatalf("the trace does not show the push:\n%s", traced)
	}
	for _, line := range strings.Split(string(traced), "\n") {
		if strings.Contains(line, "maintenance run") || strings.Contains(line, "gc --auto") {
			t.Errorf("git started maintenance: %s", line)
		}
	}
}
