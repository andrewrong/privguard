package main

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/vault"
)

// ruleSettings is what of a config directory decides how a repository is
// judged, also where its present content shows no difference.
type ruleSettings struct {
	settings
	global, project []string                // the words lists
	vaults          map[string]*vault.Vault // by name, in lower case
}

// ruleSettingsOf reads what else of home applies to the repository of s.
func ruleSettingsOf(home string, s settings) (ruleSettings, error) {
	out := ruleSettings{settings: s}
	cfg, err := loadConfig(home)
	if err != nil {
		return out, err
	}
	out.vaults = map[string]*vault.Vault{}
	for _, v := range cfg.Vaults {
		if out.vaults[strings.ToLower(v.Name)], err = vault.Open(home, v.Name); err != nil {
			return out, namelessVault(err)
		}
	}
	if out.global, err = privguard.LoadTerms(filepath.Join(home, "words", "global.txt")); err != nil {
		return out, err
	}
	if s.Name != "" { // registered
		out.project, err = privguard.LoadTerms(filepath.Join(home, "words", s.Name+".txt"))
	}
	return out, err
}

// loosened says where now lets more pass than before. It counts and names
// keys, never a word or a value.
func loosened(before, now ruleSettings) []string {
	var out []string
	say := func(n int, format string) {
		if n > 0 {
			out = append(out, fmt.Sprintf(format, n))
		}
	}
	say(missing(folded(before.global), folded(now.global)), "the global words list has %d word(s) fewer")
	switch {
	case before.Name != "" && now.Name == "":
		say(len(before.project), "no longer registered: its project words list is not loaded (%d word(s))")
	default:
		say(missing(folded(before.project), folded(now.project)), "the project words list has %d word(s) fewer")
	}
	if before.strict() && !now.strict() {
		out = append(out, "registered as private, was judged as public")
	}
	if before.RequireTerms && !now.RequireTerms {
		out = append(out, "[[repo]] require_terms is turned off")
	}
	say(missing(now.Types, before.Types), "[[repo]] types has %d new entry(s)")
	say(missing(now.approved(), before.approved()), "[[repo]] approved_image has %d new or changed entry(s)")
	say(missing(slices.Collect(maps.Keys(before.vaults)), slices.Collect(maps.Keys(now.vaults))), "%d [[vault]] fewer")
	lost, rekeyed := 0, 0
	for name, old := range before.vaults {
		if kept := now.vaults[name]; kept != nil {
			switch n, otherKey := old.Lost(kept); {
			case otherKey:
				rekeyed += n
			default:
				lost += n
			}
		}
	}
	say(lost, "%d fingerprint(s) fewer in the [[vault]]s")
	say(rekeyed, "a [[vault]] key changed: %d old fingerprint(s) no longer match")
	said := func(s ruleSettings) bool { return s.Review != nil && *s.Review }
	// Also the review of a public repository, which needs no "review = true".
	if said(before) && !said(now) || before.mayReview() == nil && len(now.review.Command) > 0 && now.mayReview() != nil {
		out = append(out, "review is turned off")
	}
	if len(before.review.Command) > 0 && len(now.review.Command) == 0 {
		out = append(out, "the command of [review] is gone")
	}
	return out
}

// namelessVault is why a vault cannot be used, without the name of the vault,
// which compare does not print.
func namelessVault(err error) error {
	for inner := errors.Unwrap(err); inner != nil; inner = errors.Unwrap(err) {
		err = inner
	}
	return fmt.Errorf("a [[vault]] cannot be used: %w", err)
}

// missing is how many different values of want are not in have.
func missing[T comparable](want, have []T) int {
	seen := map[T]bool{}
	for _, v := range want {
		if !slices.Contains(have, v) {
			seen[v] = true
		}
	}
	return len(seen)
}

// folded is words as termRE matches them: the runes that Unicode simple case
// folding holds equal become one. Lower-casing would also join runes that do
// not match each other.
func folded(words []string) []string {
	least := func(r rune) rune {
		out := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			out = min(out, f)
		}
		return out
	}
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = strings.Map(least, w)
	}
	return out
}
