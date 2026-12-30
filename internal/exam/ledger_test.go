package exam

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// The ledger holds, for every case of the exam, its id and the SHA-256 of the
// whole case, the expected hits included. A line is never removed or changed:
// a case that went or changed could stop asking what it asked.
const ledger = "../../docs/exam-ledger.txt"

// entries are the ledger lines of cases.
func entries(t *testing.T, cases []Case) []string {
	t.Helper()
	var out []string
	for _, c := range cases {
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		out = append(out, c.ID+" "+hex.EncodeToString(sum[:]))
	}
	return out
}

// ledgerProblems compares the listed lines with those of the cases.
func ledgerProblems(listed, current []string) []string {
	var out []string
	ids := map[string]bool{}
	for _, line := range current {
		id, _, _ := strings.Cut(line, " ")
		ids[id] = true
	}
	known := map[string]bool{}
	for _, line := range listed {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, _, _ := strings.Cut(line, " ")
		known[id] = true
		switch {
		case !ids[id]:
			out = append(out, "removed: "+id)
		case !slices.Contains(current, line):
			out = append(out, "changed: "+id)
		}
	}
	for _, line := range current {
		if id, _, _ := strings.Cut(line, " "); !known[id] {
			out = append(out, "not in the ledger, add this line: "+line)
		}
	}
	return out
}

// covers: A7
func TestExamOnlyGrows(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(ledger)
	if err != nil {
		t.Errorf("the ledger of the exam cannot be read: %v", err)
	}
	listed := strings.Split(string(raw), "\n")
	for _, p := range ledgerProblems(listed, entries(t, embedded(t).Cases)) {
		t.Errorf("%s: %s", ledger, p)
	}
}

// The guard above is worth something only when it notices a change.
func TestExamLedgerFindsChanges(t *testing.T) {
	t.Parallel()
	before := []Case{
		{ID: "a", Op: opText, Lines: []Str{"one"}, Want: []Hit{{Rule: "P2", Kind: "email", File: "stdin", Line: 1}}},
		{ID: "b", Op: opText},
	}
	listed := entries(t, before)
	changed := func(change func(*Case)) []Case {
		out := slices.Clone(before)
		out[0].Lines, out[0].Want = slices.Clone(out[0].Lines), slices.Clone(out[0].Want)
		change(&out[0])
		return out
	}
	for name, c := range map[string]struct {
		cases   []Case
		problem string
	}{
		"the same":     {before, ""},
		"removed":      {before[1:], "removed: a"},
		"other input":  {changed(func(c *Case) { c.Lines[0] = "two" }), "changed: a"},
		"other hits":   {changed(func(c *Case) { c.Want[0].Line = 2 }), "changed: a"},
		"no hit":       {changed(func(c *Case) { c.Want = nil }), "changed: a"},
		"other rules":  {changed(func(c *Case) { c.Private = true }), "changed: a"},
		"not recorded": {append(slices.Clone(before), Case{ID: "c", Op: opText}), "not in the ledger"},
	} {
		got := ledgerProblems(listed, entries(t, c.cases))
		if c.problem == "" && len(got) > 0 || c.problem != "" && (len(got) != 1 || !strings.HasPrefix(got[0], c.problem)) {
			t.Errorf("%s: %q, want %q", name, got, c.problem)
		}
	}
}
