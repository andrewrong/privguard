package exam

import (
	"slices"
	"strings"
	"testing"
)

// covers: A2
func TestExamCatchesMarkerAndAdviceChanges(t *testing.T) {
	const reason, gitleaks = "privguard:allow sample", "gitleaks:allow"
	// A public repository judged as a private one honours its markers: the
	// hit on a marked line is missed.
	honoured := func(marker string) func(*Case) bool {
		return func(c *Case) bool {
			marked := !c.Private && holds(*c, marker)
			c.Private, c.Reasons = marked, []string{"sample"}
			return marked
		}
	}
	// A scan has no private side: there the marked line is as if not there.
	blanked := func(marker string) func(*Case) bool {
		return func(c *Case) bool {
			changed := false
			for i := range c.Commits {
				for j, f := range c.Commits[i].Files {
					f.Lines = slices.Clone(f.Lines)
					for k, line := range f.Lines {
						if strings.Contains(string(line), marker) {
							f.Lines[k], changed = "", true
						}
					}
					c.Commits[i].Files[j] = f
				}
			}
			return changed
		}
	}
	for _, m := range []struct{ name, marker, missing string }{
		{"privguard marker", reason, `missing: P2 email `},
		{"gitleaks marker", gitleaks, `missing: P1 github-pat `},
	} {
		t.Run("push "+m.name, func(t *testing.T) {
			notices(t, broken(t, opPush, honoured(m.marker)), m.missing)
		})
		t.Run("text "+m.name, func(t *testing.T) {
			notices(t, broken(t, opText, honoured(m.marker)), m.missing)
		})
		t.Run("scan "+m.name, func(t *testing.T) {
			notices(t, broken(t, opScan, blanked(m.marker)), m.missing)
		})
	}

	// A push only reminds of a generic secret, so a program that refuses one
	// differs from the list; a scan says nothing of it.
	advised := func(c Case) bool {
		return c.Op == opPush && slices.ContainsFunc(c.Want, func(h Hit) bool { return h.Kind == "generic-secret" && h.Warn })
	}
	generic := "api_" + "key = " + "Zq8vN2" + "mK5xR9" + "tB3wL7"
	unsaid := func(c Case) bool {
		return c.Op == opScan && holds(c, generic) &&
			!slices.ContainsFunc(c.Want, func(h Hit) bool { return h.Kind == "generic-secret" })
	}
	cases := embedded(t).Cases
	if !slices.ContainsFunc(cases, advised) {
		t.Error("no push case with a hit that only reminds")
	}
	if !slices.ContainsFunc(cases, unsaid) {
		t.Error("no scan case holding a generic secret")
	}
	passes(t)
}

// holds reports whether a line of the case contains part.
func holds(c Case, part string) bool {
	lines := texts(c.Lines)
	for _, commit := range c.Commits {
		for _, f := range commit.Files {
			lines = append(lines, texts(f.Lines)...)
		}
	}
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, part) })
}
