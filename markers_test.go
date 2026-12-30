package privguard

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// NoMarkers (public repositories) ignores both inline allow markers.
func TestNoMarkersIgnoresInlineMarkers(t *testing.T) {
	t.Parallel()
	cfg := Config{AllowReasons: []string{"rule-definition"}}
	for _, line := range []string{
		homePath() + " # privguard:allow rule-definition",
		"pass" + `word = "` + "Zk9qP2mX7vLw" + `" // gitleaks:allow`,
	} {
		lax, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := lax.ScanText("a", line); len(got) != 0 {
			t.Errorf("marker honoured by default, got %v", got)
		}
		strict := cfg
		strict.NoMarkers = true
		sc, err := New(strict)
		if err != nil {
			t.Fatal(err)
		}
		if got := sc.ScanText("a", line); len(got) == 0 {
			t.Error("NoMarkers: a marked line passed")
		}
	}
}

// A scan of a repository honours no inline marker: not in the tree at HEAD and
// not in a commit whose line a later commit removed.
func TestScanIgnoresInlineMarkers(t *testing.T) {
	t.Parallel()
	marked := "key = \"" + ghToken() + "\" // " + j("gitleaks:", "allow") + "\n"
	r := newGateRepo(t, map[string]string{"a.txt": marked})
	ctx := context.Background()
	hits, err := ScanTreeHits(ctx, r.dir, "HEAD", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !has(hits, "github-pat") {
		t.Errorf("tree: a marked secret passed: %v", hits)
	}
	r.commit("removed", noreplyAddr, map[string]string{"a.txt": "clean\n"})
	found, err := ScanPublication(ctx, r.dir, []string{"zq" + "alias"})
	if err != nil {
		t.Fatal(err)
	}
	if !has(found, "github-pat") {
		t.Errorf("history: a marked secret passed: %v", found)
	}
}

// What a scan prints never repeats a private word that is part of a file name.
func TestScanMasksPrivateWordsInFileNames(t *testing.T) {
	t.Parallel()
	term := "zq" + "alias"
	r := newGateRepo(t, map[string]string{
		term + "/notes.txt": "at " + homePath() + "\n",
		term + ".png":       "\x89PNG\x00" + strings.Repeat("x", MaxImageBytes),
	})
	ctx := context.Background()
	found, err := ScanPublication(ctx, r.dir, []string{term})
	if err != nil {
		t.Fatal(err)
	}
	base, err := ScanTree(ctx, r.dir, "HEAD", []string{term})
	if err != nil {
		t.Fatal(err)
	}
	out := describe(&Refusal{Findings: found}) + "\n" + strings.Join(ImageNotes(found), "\n") + fmt.Sprintf("\n%+v", base.Kinds)
	if strings.Contains(out, term) {
		t.Errorf("the word is printed:\n%s", out)
	}
	for _, want := range []string{"[redacted:owner-literal]/notes.txt:1: abs-path", "[redacted:owner-literal].png@", "forbidden-file"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
