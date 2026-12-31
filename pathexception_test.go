package privguard

import (
	"maps"
	"slices"
	"testing"
)

// covers: A1
func TestGitleaksAllowNeverPassesPath(t *testing.T) {
	t.Parallel()
	inPath := homePath() + "/" + ghToken() + "/x"
	cfg := Config{Literals: []string{"zqalias"}, AllowReasons: []string{"rule-definition"}}
	for name, line := range map[string]string{
		"token in a path":     inPath,
		"word beside it":      homePath() + "/zqalias/" + ghToken(),
		"unregistered reason": inPath + " " + j("privguard:", "allow nobody"),
	} {
		if got := scanKinds(t, cfg, markedLine(line)); !slices.Equal(got, []string{"abs-path"}) {
			t.Errorf("%s: got %v, want abs-path", name, got)
		}
	}
	two := inPath + " " + inPath
	if got := scanKinds(t, cfg, markedLine(two)); !slices.Equal(got, []string{"abs-path", "abs-path"}) {
		t.Errorf("two paths: got %v, want abs-path twice", got)
	}
	r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("marked", noreplyAddr, map[string]string{"b.txt": markedLine(inPath) + "\n"})
	if got := kinds(refusal(t, r.check("")).Findings); !slices.Equal(got, []string{"abs-path"}) {
		t.Errorf("push: got %v, want abs-path", got)
	}
}

// compare reads a line as Judge does: the path is refused, the token is not.
//
// covers: A1
func TestGitleaksAllowNeverPassesPathInJudge(t *testing.T) {
	t.Parallel()
	sc, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	sc.each = true
	got := map[string]bool{}
	for _, f := range sc.ScanText("x.md", markedLine(homePath()+"/"+ghToken()+"/x")) {
		got[f.Kind] = f.allowed
	}
	if want := map[string]bool{"abs-path": false, "github-pat": true}; !maps.Equal(got, want) {
		t.Errorf("allowed by kind: got %v, want %v", got, want)
	}
}
