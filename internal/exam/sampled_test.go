package exam

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// covers: A4
func TestSampledMeansRuleItselfFired(t *testing.T) {
	// The own private-key rule hits a header alone; the gitleaks rule of the
	// same name needs the whole block.
	t.Parallel()
	begin, end := "-----BEG"+"IN PRIV"+"ATE KEY-----", "-----END PRIV"+"ATE KEY-----"
	body := strings.Repeat("Zq8vN2mK5x", 7)
	gl, err := gitleaks.Load()
	if err != nil {
		t.Fatal(err)
	}
	all := gl.AllIDs()
	slices.Sort(all)
	for name, c := range map[string]struct {
		line    string
		sampled []string
	}{
		"the own rule alone":    {begin, nil},
		"the gitleaks rule too": {begin + body + end, []string{"private-key"}},
	} {
		set, err := Load(withCases(t, "- id: q\n  op: text\n  lines: ['"+c.line+"']\n"+
			"  want:\n    - {rule: P1, kind: private-key, file: stdin, line: 1}\n"))
		if err != nil {
			t.Fatal(err)
		}
		report, err := set.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Problems) > 0 {
			t.Fatalf("%s: %q", name, report.Problems)
		}
		if !slices.Equal(report.Sampled, c.sampled) {
			t.Errorf("%s: sampled %q, want %q", name, report.Sampled, c.sampled)
		}
		both := slices.Concat(report.Sampled, report.Unsampled)
		slices.Sort(both)
		if !slices.Equal(both, all) {
			t.Errorf("%s: %d rules with and without a sample, want every one of %d once", name, len(both), len(all))
		}
	}
}

// A rule that a case hits in passing, without expecting it, has no sample.
func TestSampledIgnoresUnexpectedRule(t *testing.T) {
	t.Parallel()
	token := "ghp_" + "Qm7Rk2Vx9Tb4Ln8Wc3Hp6Zd1Fs5Jg0Yv7Ae2"
	key := "AKIA" + "Q3MZ7KPTX5RW2NBD"
	generic := "api_" + "key = " + "Zq8vN2" + "mK5xR9" + "tB3wL7"
	gl, err := gitleaks.Load()
	if err != nil {
		t.Fatal(err)
	}
	set := Set{Cases: []Case{{ID: "q", Op: opText, Lines: []Str{Str(token), Str(key), Str(generic)},
		Want: []Hit{{Rule: "P1", Kind: "github-pat", File: "stdin", Line: 1}}}}}
	got := set.sampled(gl)
	if len(got) != 1 || !got["github-pat"] {
		t.Errorf("sampled %v, want github-pat alone", got)
	}
}
