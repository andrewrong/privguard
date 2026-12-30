package gitleaks

import (
	"slices"
	"testing"
)

func load(t *testing.T) *Set {
	t.Helper()
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The embedded rule set loads, every rule compiles, and only the generic rule
// is left out of the blocking ones.
func TestPrivguardEmbeddedRulesLoad(t *testing.T) {
	t.Parallel()
	s := load(t)
	for _, r := range append([]*glRule{s.generic}, s.blocking...) {
		if err := r.compile(); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.blocking) < 150 {
		t.Fatalf("blocking rules: %d", len(s.blocking))
	}
	if slices.Contains(s.IDs(), genericID) {
		t.Error("generic rule is blocking")
	}
}

// A path-only rule (no regex) can never produce a line hit, so no line may be
// handed to it: its empty regexp would otherwise run on every line of every
// file.
func TestPrivguardPathOnlyRuleSkipsLines(t *testing.T) {
	t.Parallel()
	n := 0
	for _, r := range load(t).blocking {
		if r.raw.Regex != "" {
			continue
		}
		n++
		if r.hasKeyword("any line at all") {
			t.Errorf("rule %s has no regex but is offered lines", r.id)
		}
	}
	if n == 0 {
		t.Fatal("no path-only rule in the embedded set; the test lost its subject")
	}
}
