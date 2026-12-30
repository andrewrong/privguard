package privguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testEmail() string { return j("qa", "@", "zqmail", ".", "zz") }

var testIdentity = []string{"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=" + noreplyAddr,
	"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=" + noreplyAddr}

func (r *gateRepo) git(args ...string) { r.t.Helper(); gitIn(r.t, r.dir, testIdentity, args...) }

func (r *gateRepo) write(name, body string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// conflictedMerge leaves main in the middle of a conflicting merge of "side".
func conflictedMerge(t *testing.T) *gateRepo {
	t.Helper()
	r := newGateRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("checkout", "-q", "-b", "side")
	r.commit("side", noreplyAddr, map[string]string{"a.txt": "side\n"})
	r.git("checkout", "-q", "main")
	r.commit("main", noreplyAddr, map[string]string{"a.txt": "main\n"})
	cmd := exec.Command("git", "merge", "--no-commit", "side")
	cmd.Dir, cmd.Env = r.dir, append(repos.Env(ScrubbedGitEnv()), testIdentity...)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "CONFLICT") {
		t.Fatalf("expected a merge conflict (%v):\n%s", err, out)
	}
	return r
}

func (r *gateRepo) finishMerge() {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "-m", "merge side")
}

func TestPushGateScansMergeConflictResolution(t *testing.T) {
	t.Parallel()
	r := conflictedMerge(t)
	r.write("a.txt", "main\nside\nwrite to "+testEmail()+"\n")
	r.write("new.env.local", "x\n")
	r.write(".env", "x\n")
	r.finishMerge()
	got := describe(refusal(t, r.check("")))
	for _, want := range []string{"a.txt@", ":3: email [P2]", ".env@", "forbidden-file [P3]"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestPushGateMergeDoesNotRepeatParentContent(t *testing.T) {
	t.Parallel()
	r := conflictedMerge(t)
	r.write("a.txt", "main\nside\n")
	r.finishMerge()
	if err := r.check(""); err != nil {
		t.Fatalf("clean resolution: %v", err)
	}
	// Content a parent already holds belongs to that parent's commit only.
	r = newGateRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("checkout", "-q", "-b", "side")
	r.commit("side", noreplyAddr, map[string]string{"b.txt": testEmail() + "\n"})
	r.git("checkout", "-q", "main")
	r.commit("main", noreplyAddr, map[string]string{"a.txt": "two\n"})
	r.git("merge", "-q", "--no-ff", "-m", "merge", "side")
	ref := refusal(t, r.check(""))
	if len(ref.Findings) != 1 {
		t.Errorf("want only the side commit's finding:\n%s", describe(ref))
	}
}

func TestPushGateScansFileNamesWithoutRepeatingThem(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": "one\n"})
	r.commit("add", noreplyAddr, map[string]string{"to-" + testEmail() + ".txt": "at " + homePath() + "\n"})
	got := describe(refusal(t, r.check("")))
	if !strings.Contains(got, "path-email [P2]") || !strings.Contains(got, ":1: abs-path [P2]") {
		t.Errorf("findings:\n%s", got)
	}
	if strings.Contains(got, testEmail()) {
		t.Errorf("a finding repeats the file name:\n%s", got)
	}
}

func TestPushGateScansFilesMarkedNoDiff(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": "one\n"})
	r.commit("hide", noreplyAddr, map[string]string{".gitattributes": "a.txt -diff\n", "a.txt": testEmail() + "\n"})
	if got := describe(refusal(t, r.check(""))); !strings.Contains(got, ":1: email") {
		t.Errorf("findings:\n%s", got)
	}
}

func TestPushGateSkipsSubmoduleLinksAndSeesTypeChanges(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+",sub")
	r.git("commit", "-q", "-m", "link")
	if err := r.check(""); err != nil {
		t.Fatalf("a submodule link is not a file: %v", err)
	}
	if err := os.Remove(filepath.Join(r.dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(homePath(), filepath.Join(r.dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	r.git("add", "a.txt")
	r.git("commit", "-q", "-m", "retype")
	if got := describe(refusal(t, r.check(""))); !strings.Contains(got, "abs-path") {
		t.Errorf("findings:\n%s", got)
	}
}
