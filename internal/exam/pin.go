package exam

import (
	"slices"

	"github.com/andrewrong/privguard/internal/gitleaks"
	"github.com/andrewrong/privguard/internal/lookalike"
	"github.com/andrewrong/privguard/internal/reserved"
)

// Pin is the gitleaks rule set the exam was made for. Most of its rules have no
// case, so this is what notices that one is gone or has changed.
type Pin struct {
	SHA256 string   `yaml:"sha256"` // of the vendored rule file
	Rules  []string `yaml:"rules"`  // every id in it
	// NeverHits are the rules that cannot hit: they have no expression.
	NeverHits []string `yaml:"never_hits"`
}

// Reserved are the lists that let an address through, as the exam was made
// for them. A case can ask about one entry only; this notices every entry that
// is gone or new.
type Reserved struct {
	Suffixes        []string `yaml:"suffixes"`
	Domains         []string `yaml:"domains"`
	Hosts           []string `yaml:"hosts"`
	AssetExtensions []string `yaml:"asset_extensions"`
}

// differences compares the pinned lists with those of the program.
func (r Reserved) differences() []string {
	var out []string
	for _, list := range []struct {
		name            string
		pinned, current []string
	}{
		{"suffixes", r.Suffixes, reserved.Suffixes()},
		{"domains", r.Domains, reserved.Domains()},
		{"hosts", r.Hosts, reserved.Hosts()},
		{"asset_extensions", r.AssetExtensions, lookalike.AssetExts()},
	} {
		out = append(out, listDifferences("reserved "+list.name, list.pinned, list.current)...)
	}
	return out
}

// listDifferences names the entries only one of the lists has.
func listDifferences(what string, pinned, current []string) []string {
	var out []string
	for _, v := range pinned {
		if !slices.Contains(current, v) {
			out = append(out, what+": missing: "+v)
		}
	}
	for _, v := range current {
		if !slices.Contains(pinned, v) {
			out = append(out, what+": not in the pinned list: "+v)
		}
	}
	return out
}

// differences compares the pin with the rules the program has: their ids and
// the digest of their file.
func (p Pin) differences(ids []string) []string {
	out := listDifferences("gitleaks rules", p.Rules, ids)
	if p.SHA256 != gitleaks.Digest() {
		out = append(out, "gitleaks rules: the rule file is not the pinned one")
	}
	return out
}
