package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that again reads less of a tag object or of a binary asset differs
// from the exam, in cases that start no git.
//
// covers: A7
func TestExamCatchesWeakerObjectChecks(t *testing.T) {
	set := embedded(t)
	// asked: a text case about a tag object or an asset, as is says, holds
	// mark in its input and expects a refusal of kind behind it.
	asked := func(is func(Case) bool, mark, kind string) bool {
		return slices.ContainsFunc(set.Cases, func(c Case) bool {
			return c.Op == opText && is(c) && strings.Contains(c.input(), mark) && refuses(c, kind)
		})
	}
	tag := func(c Case) bool { return c.TagObject }
	asset := func(c Case) bool { return c.Asset != "" }
	for what, ok := range map[string]bool{
		"text behind a control character":  asked(tag, "\x01", "npm-access-token"),
		"text behind a signature":          asked(tag, "-----END PGP SIGNATURE-----\n", "email"),
		"a signature without an end":       asked(tag, "-----BEGIN PGP SIGNATURE-----\n", "phone"),
		"a marker in an asset":             asked(asset, "gitleaks"+":allow", "github-pat"),
		"a numeric word long enough":       asked(asset, "739150", "owner-literal"),
		"a numeric word one digit shorter": asked(asset, "58213", "owner-literal"),
	} {
		if !ok {
			t.Errorf("no case asks about %s", what)
		}
	}
	noProblems(t)
}
