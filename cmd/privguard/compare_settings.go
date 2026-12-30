package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andrewrong/privguard"
)

// ruleSettings is what of a config directory decides how a repository is
// judged, also where its present content shows no difference.
type ruleSettings struct {
	settings
	global, project []string // the words lists
	vaults          []string // the names of the [[vault]]s
}

// ruleSettingsOf reads what else of home applies to the repository of s.
func ruleSettingsOf(home string, s settings) (ruleSettings, error) {
	out := ruleSettings{settings: s}
	cfg, err := loadConfig(home)
	if err != nil {
		return out, err
	}
	for _, v := range cfg.Vaults {
		out.vaults = append(out.vaults, strings.ToLower(v.Name))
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
	say(missing(lower(before.global), lower(now.global)), "the global words list has %d word(s) fewer")
	switch {
	case before.Name != "" && now.Name == "":
		say(len(before.project), "no longer registered: its project words list is not loaded (%d word(s))")
	default:
		say(missing(lower(before.project), lower(now.project)), "the project words list has %d word(s) fewer")
	}
	if before.strict() && !now.strict() {
		out = append(out, "registered as private, was judged as public")
	}
	say(missing(now.Types, before.Types), "[[repo]] types has %d new entry(s)")
	say(missing(now.approved(), before.approved()), "[[repo]] approved_image has %d new or changed entry(s)")
	say(missing(before.vaults, now.vaults), "%d [[vault]] fewer")
	return out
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

// lower is words as they match: whatever their case.
func lower(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = strings.ToLower(w)
	}
	return out
}
