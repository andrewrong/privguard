package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that changes what a marker excuses in a private repository, or
// which registration it reads, differs from the exam.
//
// covers: A4
func TestExamCatchesPrivateMarkerChanges(t *testing.T) {
	set := embedded(t)
	const registry = ".privguard/allow.yaml"
	privguard, gitleaks := "privguard"+":allow ", "gitleaks"+":allow"
	// registers: one of the commits registers reason.
	registers := func(commits []Commit, reason string) bool {
		return slices.ContainsFunc(commits, func(m Commit) bool {
			return slices.ContainsFunc(m.Files, func(f File) bool {
				return string(f.Path) == registry && slices.Contains(texts(f.Lines), "  - id: "+reason)
			})
		})
	}
	// The values a line can hold, and the words that show it holds one.
	values := map[string]func(c Case, line string) bool{
		"token":            func(_ Case, l string) bool { return strings.Contains(l, "ghp_") },
		"private key":      func(_ Case, l string) bool { return strings.Contains(l, "PRIV"+"ATE KEY") },
		"url password":     func(_ Case, l string) bool { return strings.Contains(l, "://zq:") },
		"password literal": func(_ Case, l string) bool { return strings.Contains(l, "pass"+"wd = ") },
		"email":            func(_ Case, l string) bool { return strings.Contains(l, "zqmail.zz") && !strings.Contains(l, "://") },
		"word": func(c Case, l string) bool {
			return slices.ContainsFunc(texts(c.Words), func(v string) bool { return strings.Contains(l, v) })
		},
		"real value": func(c Case, l string) bool {
			return slices.ContainsFunc(texts(c.Vault), func(v string) bool { return strings.Contains(l, v) })
		},
	}
	// ask: a private push has a line with the value and a marker, and expects
	// it to be refused or to pass.
	ask := func(value string, refused bool, marked func(c Case, line string) bool) bool {
		return slices.ContainsFunc(set.Cases, func(c Case) bool {
			return c.Op == opPush && c.Private && slices.ContainsFunc(c.Commits, func(m Commit) bool {
				return slices.ContainsFunc(m.Files, func(f File) bool {
					for i, l := range texts(f.Lines) {
						hit := slices.ContainsFunc(c.Want, func(h Hit) bool {
							return !h.Warn && h.File == string(f.Path) && h.Line == i+1
						})
						if values[value](c, l) && marked(c, l) && hit == refused {
							return true
						}
					}
					return false
				})
			})
		})
	}
	registered := func(c Case, l string) bool {
		return strings.Contains(l, privguard+"sample") && registers(c.Base, "sample")
	}
	unregistered := func(c Case, l string) bool {
		return strings.Contains(l, privguard+"nobody") && !registers(c.Base, "nobody") && !registers(c.Commits, "nobody")
	}
	// The id is registered by what is pushed, not by what the remote has.
	pushedOnly := func(c Case, l string) bool {
		return strings.Contains(l, privguard+"fresh") && !registers(c.Base, "fresh") && registers(c.Commits, "fresh")
	}
	other := func(_ Case, l string) bool { return strings.Contains(l, gitleaks) }
	for _, q := range []struct {
		marker  string
		is      func(Case, string) bool
		refused bool
		values  []string
	}{
		{"a registered reason", registered, true, []string{"token", "private key", "url password", "real value"}},
		{"a registered reason", registered, false, []string{"password literal", "word", "email"}},
		{"the gitleaks marker", other, false, []string{"token", "private key", "url password", "password literal"}},
		{"the gitleaks marker", other, true, []string{"word", "email", "real value"}},
		{"an unregistered reason", unregistered, true, []string{"password literal", "word", "email"}},
		{"a reason only the push registers", pushedOnly, true, []string{"password literal", "word", "email"}},
	} {
		for _, value := range q.values {
			if !ask(value, q.refused, q.is) {
				t.Errorf("no private push with a %s under %s, refused: %t", value, q.marker, q.refused)
			}
		}
	}
	noProblems(t)
}
