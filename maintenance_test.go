package privguard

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
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	trace := append([]string{"GIT_TRACE=" + log}, testIdentity...)
	gitIn(t, r.dir, trace, "commit", "-q", "--allow-empty", "-m", "work")
	gitIn(t, r.dir, trace, "push", "-q", "origin", "main")
	traced, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(traced), "receive-pack") {
		t.Fatalf("the trace does not show the push:\n%s", traced)
	}
	for _, line := range strings.Split(string(traced), "\n") {
		if strings.Contains(line, "maintenance") || strings.Contains(line, "gc --auto") {
			t.Errorf("git started maintenance: %s", line)
		}
	}
}
