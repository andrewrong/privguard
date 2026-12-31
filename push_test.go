package privguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/testrepo"
)

var zeroID = strings.Repeat("0", 40)

func (r *gateRepo) rev(name string) string {
	r.t.Helper()
	out, err := gitOut(context.Background(), r.dir, "rev-parse", name)
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// pushRepo is a repository whose main branch is already on a bare remote.
func pushRepo(t *testing.T, files map[string]string) *gateRepo {
	t.Helper()
	r, bare := &gateRepo{t: t, dir: t.TempDir()}, t.TempDir()
	repos.Copy(t, fmt.Sprintf("pushed %q", files), func(dirs map[string]string) {
		built := buildGateRepo(t, dirs["work"], files)
		gitIn(t, dirs["remote"], nil, "init", "-q", "--bare", "-b", "main")
		built.git("remote", "add", "origin", dirs["remote"])
		built.git("push", "-q", "origin", "main")
	}, testrepo.Part{Name: "work", To: r.dir}, testrepo.Part{Name: "remote", To: bare})
	return r
}

// line is a pre-push stdin line pushing the local ref to the same remote name.
func (r *gateRepo) line(ref, remoteID string) string {
	return ref + " " + r.rev(ref) + " " + ref + " " + remoteID + "\n"
}

func (r *gateRepo) push(c PushCheck, input string) error {
	r.t.Helper()
	refs, err := ParsePushRefs(strings.NewReader(input))
	if err != nil {
		r.t.Fatal(err)
	}
	return c.Check(context.Background(), r.dir, refs)
}

func wantFindings(t *testing.T, err error, wants ...string) {
	t.Helper()
	got := describe(refusal(t, err))
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in:\n%s", w, got)
		}
	}
	if strings.Contains(got, testEmail()) {
		t.Errorf("findings repeat the value:\n%s", got)
	}
}

func TestPushCheckScansNewBranchCommits(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("checkout", "-q", "-b", "work")
	r.commit("clean", noreplyAddr, map[string]string{"a.txt": "two\n"})
	if err := r.push(PushCheck{}, r.line("refs/heads/work", zeroID)); err != nil {
		t.Fatalf("clean: %v", err)
	}
	r.commit("bad", noreplyAddr, map[string]string{"a.txt": testEmail() + "\n"})
	r.commit("fixed", noreplyAddr, map[string]string{"a.txt": "three\n"})
	wantFindings(t, r.push(PushCheck{}, r.line("refs/heads/work", zeroID)), "a.txt@", ":1: email [P2]")
}

func TestPushCheckSkipsWhatARemoteHasAndDeletions(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": testEmail() + "\n"})
	bare := t.TempDir()
	gitIn(t, bare, nil, "init", "-q", "--bare", "-b", "main")
	r.git("remote", "add", "origin", bare)
	r.git("push", "-q", "origin", "main")
	published := r.rev("main")
	r.commit("next", noreplyAddr, map[string]string{"b.txt": "ok\n"})
	if err := r.push(PushCheck{}, r.line("refs/heads/main", published)); err != nil {
		t.Fatalf("published commit scanned again: %v", err)
	}
	if err := r.push(PushCheck{}, "(delete) "+zeroID+" refs/heads/old "+published+"\n"); err != nil {
		t.Fatalf("deletion: %v", err)
	}
}

func TestPushCheckScansForcePushedHistory(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.commit("second", noreplyAddr, map[string]string{"a.txt": "two\n"})
	r.git("push", "-q", "origin", "main")
	old := r.rev("main")
	r.git("reset", "-q", "--hard", "HEAD~1")
	r.commit("rewritten "+testEmail(), noreplyAddr, map[string]string{"a.txt": "other\n"})
	wantFindings(t, r.push(PushCheck{}, r.line("refs/heads/main", old)), "message:1: email")
}

func TestPushCheckScansAnnotatedTags(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("tag", "-a", "-m", "release\n\nby "+testEmail(), "v1")
	wantFindings(t, r.push(PushCheck{}, r.line("refs/tags/v1", zeroID)), "tag:v1 message:3: email")
	gitIn(t, r.dir, []string{"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=" + testEmail()}, "tag", "-a", "-m", "ok", "v2")
	wantFindings(t, r.push(PushCheck{}, r.line("refs/tags/v2", zeroID)), "tag:v2: tagger-email [P4]")
	// A tag of a tag is followed to the end.
	r.git("tag", "-a", "-m", "outer", "v3", "v1")
	wantFindings(t, r.push(PushCheck{}, r.line("refs/tags/v3", zeroID)), "tag:v1 message")
	r.git("tag", "-a", "-m", "fine", "v4")
	r.git("tag", "light")
	if err := r.push(PushCheck{}, r.line("refs/tags/v4", zeroID)+r.line("refs/tags/light", zeroID)); err != nil {
		t.Fatalf("clean tags: %v", err)
	}
}

func TestPushCheckScansRefNamesAndRefusesUncheckableRefs(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("branch", "to-"+testEmail())
	wantFindings(t, r.push(PushCheck{}, r.line("refs/heads/to-"+testEmail(), zeroID)), "ref-email")
	r.git("tag", "tree", "HEAD^{tree}")
	err := r.push(PushCheck{}, r.line("refs/tags/tree", zeroID))
	var ref *Refusal
	if err == nil || errors.As(err, &ref) {
		t.Errorf("a ref to a tree: err = %v", err)
	}
	if _, err := ParsePushRefs(strings.NewReader("refs/heads/main abc\n")); err == nil {
		t.Error("malformed line accepted")
	}
}

func TestPushCheckScansMergeResolution(t *testing.T) {
	t.Parallel()
	r := conflictedMerge(t)
	bare := t.TempDir()
	gitIn(t, bare, nil, "init", "-q", "--bare", "-b", "main")
	r.git("remote", "add", "origin", bare)
	r.git("push", "-q", "origin", "side", "HEAD:refs/heads/main")
	r.write("a.txt", testEmail()+"\n")
	r.finishMerge()
	wantFindings(t, r.push(PushCheck{}, r.line("refs/heads/main", zeroID)), "a.txt@", ":1: email")
}

func TestPushCheckWordsAndMarkers(t *testing.T) {
	t.Parallel()
	allow := "reasons:\n  - id: sample\n    why: test\n"
	term := "zq" + "alias"
	r := pushRepo(t, map[string]string{"a.txt": "one\n", ".privguard/allow.yaml": allow})
	r.commit("work", noreplyAddr, map[string]string{"a.txt": testEmail() + " privguard" + ":allow sample\n"})
	line := r.line("refs/heads/main", zeroID)
	if err := r.push(PushCheck{}, line); err != nil {
		t.Fatalf("registered marker: %v", err)
	}
	wantFindings(t, r.push(PushCheck{NoMarkers: true}, line), ":1: email")
	r.commit("word", noreplyAddr, map[string]string{"b.txt": term + "\n"})
	wantFindings(t, r.push(PushCheck{Terms: []string{term}}, r.line("refs/heads/main", zeroID)), "b.txt@", "owner-literal")
}

func TestPushCheckKnownFileTypes(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.csv": "x,1\n"})
	if err := r.push(PushCheck{}, r.line("refs/heads/main", zeroID)); err != nil {
		t.Fatalf("first publication takes its own file types: %v", err)
	}
	r = pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.commit("new type", noreplyAddr, map[string]string{"a.csv": "x,1\n"})
	line := r.line("refs/heads/main", zeroID)
	wantFindings(t, r.push(PushCheck{}, line), "file-type-not-allowed")
	if err := r.push(PushCheck{Types: []string{".csv"}}, line); err != nil {
		t.Fatalf("configured type: %v", err)
	}
	// A file without an extension is named as it is, capitals included.
	r.commit("base name", noreplyAddr, map[string]string{"Procfile": "web: x\n"})
	if err := r.push(PushCheck{Types: []string{".CSV", "Procfile"}}, r.line("refs/heads/main", zeroID)); err != nil {
		t.Fatalf("configured base name: %v", err)
	}
	if err := os.WriteFile(filepath.Join(r.dir, "k.pem"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.git("add", "k.pem")
	r.git("commit", "-q", "-m", "key")
	wantFindings(t, r.push(PushCheck{Types: []string{".csv", ".pem"}}, r.line("refs/heads/main", zeroID)), "forbidden-file")
}

func TestScanPublicationCoversTagMessages(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("tag", "-a", "-m", "by "+testEmail(), "v1")
	found, err := ScanPublication(context.Background(), r.dir, []string{"zq" + "alias"})
	if err != nil {
		t.Fatal(err)
	}
	wantFindings(t, &Refusal{Findings: found}, "tag:v1 message:1: email")
}

// A branch without a fake data file has nothing to remind of; the branches
// after it are still looked at.
//
// covers: A3
func TestFakeFileReminderOnLaterBranch(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("checkout", "-q", "-b", "plain")
	r.commit("plain", noreplyAddr, map[string]string{"b.txt": "two\n"})
	r.git("checkout", "-q", "-b", "faked", "main")
	r.commit("faked", noreplyAddr, map[string]string{"c.fake.json": "{}\n"})
	var warned []string
	check := PushCheck{Warn: func(text string) { warned = append(warned, text) }}
	if err := r.push(check, r.line("refs/heads/plain", zeroID)+r.line("refs/heads/faked", zeroID)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(warned, "\n"); !strings.Contains(got, "c.fake.json: the manifest is missing") {
		t.Errorf("no reminder for the later branch:\n%s", got)
	}
}
