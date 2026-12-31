package privguard

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Every entry point that knows the file's name gives the same answer: the same
// lines refused, the same markers honoured.
//
// covers: A3
func TestUnquotedPasswordSameEverywhere(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	line := "DB_PASSWORD=" + plainValue()
	body := strings.Join([]string{
		line,
		line + " # gitleaks:allow",
		line + " # " + j("privguard:", "allow fixture"),
		line + " # " + j("privguard:", "allow unknown"),
		"DB_PASSWORD=${DB_PASSWORD}",
	}, "\n") + "\n"
	const name = "app.env.example"
	r := newGateRepo(t, map[string]string{
		".privguard/allow.yaml": "reasons:\n  - id: fixture\n    why: a test value\n", "a.txt": "x\n"})
	r.commit("add", noreplyAddr, map[string]string{name: body})

	lines := func(fs []Finding) []int {
		var out []int
		for _, f := range fs {
			if f.Kind == pwKind && strings.HasPrefix(f.File, name) {
				out = append(out, f.Line)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	check := func(entry string, got, want []int) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: lines %v, want %v", entry, got, want)
		}
	}
	// Where markers count, and where none does.
	marked, strict := []int{1, 4}, []int{1, 2, 3, 4}

	sc := mustScanner(t, Config{AllowReasons: []string{"fixture"}})
	check("Scan", lines(sc.Scan(name, []byte(body))), marked)
	check("Scan, strict", lines(sc.Strict().Scan(name, []byte(body))), strict)
	gate := PushGate{TermsPath: filepath.Join(t.TempDir(), "absent.txt")}
	// PushGate wants a registered reason beside gitleaks:allow.
	check("PushGate", lines(refusal(t, gate.Check(ctx, r.dir, "base", "HEAD")).Findings), []int{1, 2, 4})
	push := func(c PushCheck) []int {
		return lines(refusal(t, c.Check(ctx, r.dir, []PushRef{{"refs/heads/main", r.rev("HEAD"), "refs/heads/main", strings.Repeat("0", 40)}})).Findings)
	}
	check("check-push, public", push(PushCheck{NoMarkers: true}), strict)
	published, err := ScanPublication(ctx, r.dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	check("ScanPublication", lines(published), strict)
	tree, err := ScanTreeHits(ctx, r.dir, "HEAD", nil)
	if err != nil {
		t.Fatal(err)
	}
	check("scan of the tree", lines(tree), strict)

	// Entry points that do not know the file's name do not change.
	if got := sc.ScanText("stdin", line); len(got) != 0 {
		t.Errorf("ScanText: %v", got)
	}
	if got := Redact(line); got != line {
		t.Errorf("Redact changed a line of no file")
	}
}
