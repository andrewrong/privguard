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
	sources         map[string]vault.Source // the [[vault]] of each, likewise
	doctor          doctorConfig
}

// ruleSettingsOf reads what else of home applies to the repository of s.
func ruleSettingsOf(home string, s settings) (ruleSettings, error) {
	out := ruleSettings{settings: s}
	cfg, err := loadConfig(home)
	if err != nil {
		return out, err
	}
	out.doctor = cfg.Doctor
	out.vaults, out.sources = map[string]*vault.Vault{}, map[string]vault.Source{}
	for _, v := range cfg.Vaults {
		out.sources[strings.ToLower(v.Name)] = v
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
	say(missing(matched(before.global), matched(now.global)), "the global words list has %d word(s) fewer")
	switch {
	case before.Name != "" && now.Name == "":
		say(len(before.project), "no longer registered: its project words list is not loaded (%d word(s))")
	default:
		say(missing(matched(before.project), matched(now.project)), "the project words list has %d word(s) fewer")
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
	out = append(out, changedCommands(before, now)...)
	return append(out, loosenedLimits(before, now)...)
}

// loosenedLimits says which limits are weaker than they were, by the values in
// effect: a default written out is no change.
func loosenedLimits(before, now ruleSettings) []string {
	var out []string
	if old, calls := before.review.maxCalls(), now.review.maxCalls(); calls < old {
		out = append(out, fmt.Sprintf("[review] max_calls is lower: %d, now %d", old, calls))
	}
	older := 0
	for name, old := range before.sources {
		if kept, ok := now.sources[name]; ok && kept.MaxAge() > old.MaxAge() {
			older++
		}
	}
	if older > 0 {
		out = append(out, fmt.Sprintf("max_age_days of %d [[vault]](s) is higher", older))
	}
	// The paths as doctor takes them.
	cleaned := func(paths []string) []string {
		out := make([]string, len(paths))
		for i, p := range paths {
			out[i] = filepath.Clean(p)
		}
		return out
	}
	if n := missing(cleaned(now.doctor.Exclude), cleaned(before.doctor.Exclude)); n > 0 {
		out = append(out, fmt.Sprintf("[doctor] exclude has %d new entry(s)", n))
	}
	if n := missing(cleaned(before.doctor.Roots), cleaned(now.doctor.Roots)); n > 0 {
		out = append(out, fmt.Sprintf("[doctor] roots has %d entry(s) fewer", n))
	}
	return out
}

// changedCommands says which commands are not the ones they were. Nothing tells
// what another program or argument does, so each change counts as weaker.
func changedCommands(before, now ruleSettings) []string {
	var out []string
	const unknown = "changed: cannot tell whether that is weaker"
	// A command that is new or gone is judged by what it turns on or off.
	old, review := before.review.Command, now.review.Command
	if len(old) > 0 && len(review) > 0 && !slices.Equal(old, review) {
		out = append(out, "the command of [review] "+unknown)
	}
	changed := 0
	for name, old := range before.sources {
		if kept, ok := now.sources[name]; ok && !slices.Equal(old.Command, kept.Command) {
			changed++
		}
	}
	if changed > 0 {
		out = append(out, fmt.Sprintf("the command of %d [[vault]](s) %s", changed, unknown))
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

// matched is what each of words matches: its pattern, where the runes that
// Unicode simple case folding holds equal become one. Lower-casing would also
// join runes that do not match each other.
func matched(words []string) []string {
	least := func(r rune) rune {
		out := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			out = min(out, f)
		}
		return out
	}
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = strings.Map(least, privguard.TermPattern(w))
	}
	return out
}
