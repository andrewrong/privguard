package exam

import (
	"slices"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// Pin is the gitleaks rule set the exam was made for. Most of its rules have no
// case, so this is what notices that one is gone or has changed.
type Pin struct {
	SHA256 string   `yaml:"sha256"` // of the vendored rule file
	Rules  []string `yaml:"rules"`  // every id in it
	// NeverHits are the rules that cannot hit: they have no expression.
	NeverHits []string `yaml:"never_hits"`
}

// differences compares the pin with the rules the program has: their ids and
// the digest of their file.
func (p Pin) differences(ids []string) []string {
	var out []string
	for _, id := range p.Rules {
		if !slices.Contains(ids, id) {
			out = append(out, "gitleaks rules: missing: "+id)
		}
	}
	for _, id := range ids {
		if !slices.Contains(p.Rules, id) {
			out = append(out, "gitleaks rules: not in the pinned list: "+id)
		}
	}
	if p.SHA256 != gitleaks.Digest() {
		out = append(out, "gitleaks rules: the rule file is not the pinned one")
	}
	return out
}
