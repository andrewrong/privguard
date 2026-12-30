package exam

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// covers: A4
func TestGitleaksRulesArePinned(t *testing.T) {
	t.Parallel()
	raw, err := fs.ReadFile(Files(), "gitleaks.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pin := string(raw)
	const rule = "github-pat"
	// The pin changed one way stands for the rules changed the other way.
	for name, c := range map[string]struct {
		old, new, problem string
	}{
		"as built":         {"", "", ""},
		"a rule added":     {"  - " + rule + "\n", "", "gitleaks rules: not in the pinned list: " + rule},
		"a rule gone":      {"  - " + rule + "\n", "  - " + rule + "\n  - zq-gone\n", "gitleaks rules: missing: zq-gone"},
		"contents changed": {"sha256: ", "sha256: 0", "gitleaks rules: the rule file is not the pinned one"},
	} {
		changed := strings.Replace(pin, c.old, c.new, 1)
		if c.old != "" && changed == pin {
			t.Fatalf("%s: nothing was replaced", name)
		}
		fsys := withCases(t, "- {id: q, op: text}\n")
		fsys["gitleaks.yaml"].Data = []byte(changed)
		var want []string
		if c.problem != "" {
			want = []string{c.problem}
		}
		if got := problems(t, fsys); !slices.Equal(got, want) {
			t.Errorf("%s: problems %q, want %q", name, got, want)
		}
	}
}
