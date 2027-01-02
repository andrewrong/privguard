package coverage_test

import (
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/andrewrong/privguard/internal/coverage"
)

// covers: A2
func TestQuestionsCoverVariants(t *testing.T) {
	t.Parallel()
	r := evaluation(t)
	// Thousands separators, spaces, split lines, encodings, rounding, mixed
	// languages, abbreviations and full-width digits.
	for _, variant := range []string{"comma", "spaced", "newline", "encoded", "rounded", "mixed", "abbrev", "fullwidth"} {
		types := map[string]bool{}
		for _, q := range r.set.Cases {
			if !q.Normal && q.Variant == variant {
				types[q.Type] = true
			}
		}
		if len(types) < 3 {
			t.Errorf("variant %s is asked for %d types, want 3", variant, len(types))
		}
	}
	// Rounding is written three ways, and each of them is asked.
	for _, unit := range []string{"万", "亿", "%"} {
		if !slices.ContainsFunc(r.set.Cases, func(q coverage.Case) bool {
			return !q.Normal && q.Variant == "rounded" && strings.Contains(string(q.Value), unit)
		}) {
			t.Errorf("no rounded value is written with %s", unit)
		}
	}
}

// covers: A2
func TestQuestionsCoverForms(t *testing.T) {
	t.Parallel()
	r := evaluation(t)
	han := func(s string) bool {
		return strings.ContainsFunc(s, func(c rune) bool { return unicode.Is(unicode.Han, c) })
	}
	// The six forms, each named by the id of its question.
	forms := map[string]func(q coverage.Case) bool{
		"json":   func(q coverage.Case) bool { return strings.Contains(string(q.Text), `{"`) },
		"table":  func(q coverage.Case) bool { return strings.HasPrefix(string(q.Text), "| ") },
		"assert": func(q coverage.Case) bool { return strings.HasPrefix(string(q.Text), "assert.") },
		"comment": func(q coverage.Case) bool {
			t := string(q.Text)
			return strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#")
		},
		"sentence": func(q coverage.Case) bool { return han(string(q.Text)) },
		"commit":   func(q coverage.Case) bool { return len(q.Exits) == 1 && q.Exits[0] == coverage.ExitMessage },
	}
	for _, typ := range []string{"account", "address", "holding", "amount", "health", "private-text"} {
		asked := 0
		byID := map[string]coverage.Case{}
		for _, q := range r.set.Cases {
			if !q.Normal && q.Type == typ {
				asked++
				byID[q.ID] = q
			}
		}
		if asked < 6 {
			t.Errorf("%s: %d questions, want 6", typ, asked)
		}
		for form, is := range forms {
			if q, ok := byID[typ+"-"+form]; !ok || !is(q) {
				t.Errorf("%s: no question written as %s", typ, form)
			}
		}
	}
}
