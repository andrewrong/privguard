package privguard

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRepositorySelfScan: every file of this public repository, and every file
// name, passes the rules with no allow marker honoured and no path exemption.
func TestRepositorySelfScan(t *testing.T) {
	t.Parallel()
	sc, err := New(Config{NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Env = ScrubbedGitEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	files := 0
	for _, raw := range bytes.Split(out, []byte{0}) {
		name := string(raw)
		if name == "" {
			continue
		}
		content, err := os.ReadFile(filepath.FromSlash(name))
		if os.IsNotExist(err) {
			continue // deleted in the work tree
		}
		if err != nil {
			t.Fatal(err)
		}
		files++
		for _, f := range append(sc.Scan(name, content), sc.ScanText("name of "+name, name)...) {
			t.Error(f.String())
		}
	}
	if files == 0 {
		t.Fatal("git ls-files returned nothing")
	}
}
