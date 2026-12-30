package exam

import (
	"context"
	"slices"
	"testing"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// covers: A4
func TestSampledMeansRuleItselfFired(t *testing.T) {
	gl, err := gitleaks.Load()
	if err != nil {
		t.Fatal(err)
	}
	all := embedded(t)
	// sampled takes the exam with only the case id.
	sampled := func(id string) []string {
		t.Helper()
		i := slices.IndexFunc(all.Cases, func(c Case) bool { return c.ID == id })
		if i < 0 {
			t.Fatalf("no case %s", id)
		}
		report, err := Set{Cases: all.Cases[i : i+1], Pin: all.Pin, Reserved: all.Reserved}.Run(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Problems) > 0 {
			t.Fatalf("%s: %q", id, report.Problems)
		}
		every := slices.Concat(report.Sampled, report.Unsampled)
		slices.Sort(every)
		if want := slices.Sorted(slices.Values(gl.AllIDs())); !slices.Equal(every, want) {
			t.Errorf("%s: %d rules with and %d without a sample are not the %d rules", id, len(report.Sampled), len(report.Unsampled), len(want))
		}
		return report.Sampled
	}
	for id, want := range map[string][]string{
		// A hit of the program's own rule of the same name is no sample.
		"private-key-hit":          nil,
		"private-key-hit-gitleaks": {"private-key"},
		"github-pat-hit":           {"github-pat"},
		"generic-secret-hit":       {"generic-api-key"},
		"inputs-hit-push":          {"generic-api-key", "github-pat"},
	} {
		if got := sampled(id); !slices.Equal(got, want) {
			t.Errorf("%s: sampled %q, want %q", id, got, want)
		}
	}
}
