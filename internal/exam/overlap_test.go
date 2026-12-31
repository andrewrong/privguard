package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program whose gitleaks marker again exempts an identity match that overlaps
// a secret misses a hit that the exam expects.
//
// covers: A5
func TestExamCatchesOverlapExemption(t *testing.T) {
	set := embedded(t)
	marker := "gitleaks" + ":allow"
	// The line holds a path with a token in it, and only the path is expected.
	asked := slices.ContainsFunc(set.Cases, func(c Case) bool {
		return c.Op == opPush && c.Private && slices.ContainsFunc(c.Commits, func(m Commit) bool {
			return slices.ContainsFunc(m.Files, func(f File) bool {
				for i, l := range texts(f.Lines) {
					path, token := strings.Index(l, "/ho"+"me/"), strings.Index(l, "ghp_")
					if path < 0 || token < path || strings.Contains(l[path:token], " ") || !strings.Contains(l, marker) {
						continue
					}
					want := Hit{Rule: "P2", Kind: "abs-path", File: string(f.Path), Line: i + 1}
					return slices.Contains(c.Want, want)
				}
				return false
			})
		})
	})
	if !asked {
		t.Error("no private push with a token in a path, marked for gitleaks, that is refused")
	}
	noProblems(t)
}
