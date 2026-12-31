package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/vault"
)

func (e examination) wordsFile(name string) string {
	return filepath.Join(e.home, "words", name+".txt")
}

// words says what is wrong with the lists the checks of a repository use: the
// global one and, when it is registered, its own. One word in either is enough.
func (e examination) words(entries []repoConfig) []remark {
	states := []string{"global words list"}
	files := []string{e.wordsFile("global")}
	if len(entries) > 0 {
		states = append(states, "own words list")
		files = append(files, e.wordsFile(entries[0].Name))
	}
	unreadable, filled := false, false
	for i, file := range files {
		switch privguard.StateOfTerms(file) {
		case privguard.TermsFilled:
			filled = true
			states[i] += " is filled"
		case privguard.TermsMissing:
			states[i] += " is missing"
		case privguard.TermsEmpty:
			states[i] += " is empty"
		case privguard.TermsUnreadable:
			unreadable = true
			states[i] += " cannot be read" + whyUnreadable(file)
		}
	}
	said := "the " + strings.Join(states, ", the ")
	switch {
	case unreadable:
		return []remark{{level: problem, text: "every push is refused: " + said}}
	case filled:
		return nil
	case len(entries) > 0 && entries[0].Visibility == private:
		return []remark{{level: hint, text: "only the built-in rules run: " + said}}
	}
	return []remark{{level: problem, text: "every push is refused: " + said}}
}

// registrations says of each [[repo]] what is wrong with its path, when dead
// holds why at its place, and with its own words list.
func (e examination) registrations(s *section, repos []repoConfig, dead []error, mask func(string) string) {
	for i, r := range repos {
		name := mask(r.Name)
		switch {
		case errors.Is(dead[i], errNotTop):
			s.add(problem, "the repo.path of [[repo]] %q is inside a git repository, not at its top, so the entry applies to none; "+
				"it says require_terms, so change the path if the repository has moved", name)
		case dead[i] != nil:
			// Else a hint: a disk may not be mounted, and nothing is pushed
			// from what is not there. The path is not printed.
			l, more := hint, ""
			if r.RequireTerms {
				l, more = problem, "; it says require_terms, so change the path if the repository has moved"
			}
			s.add(l, "the repo.path of [[repo]] %q leads to no git repository that can be read, so the entry applies to none%s", name, more)
		}
		own := settings{repoConfig: r}
		switch err := own.requiredTerms(e.home); {
		case err != nil:
			s.add(problem, "every check of it is refused: %s", mask(err.Error()))
		case !r.RequireTerms && privguard.StateOfTerms(e.wordsFile(r.Name)) == privguard.TermsMissing:
			s.add(hint, "[[repo]] %q has no words list of its own: words/%s.txt is missing", name, name)
		}
	}
}

// vaults says which [[vault]] need care. It runs none of their commands.
func (e examination) vaults(sources []vault.Source) (section, []*vault.Vault) {
	s := section{title: "config directory"}
	var usable []*vault.Vault
	for _, source := range sources {
		v, err := vault.Open(e.home, source.Name)
		if err != nil {
			s.add(problem, "every push is refused: vault %q cannot be used: %v", source.Name, err)
			continue
		}
		usable = append(usable, v)
		at, refreshed := v.LastRefresh()
		switch {
		case !refreshed:
			s.add(problem, "vault %q was never refreshed, so pushes of public and unregistered repositories are refused; run: privguard vault refresh %s",
				source.Name, source.Name)
		case source.Stale(at, e.now()):
			s.add(hint, "vault %q was last refreshed %s, longer ago than its max_age_days; run: privguard vault refresh %s",
				source.Name, at.UTC().Format(time.DateOnly), source.Name)
		}
	}
	return s, usable
}

// realValues finds the values of the vaults that can be used.
type realValues struct{ *vault.Set }

func (v realValues) FindValues(line string) [][2]int { return v.Find(line) }

// masker hides in a path what a rule, any words list or a vault matches.
func (e examination) masker(repos []repoConfig, vaults []*vault.Vault) (func(string) string, error) {
	var words []string
	files := []string{e.wordsFile("global")}
	for _, r := range repos {
		files = append(files, e.wordsFile(r.Name))
	}
	for _, file := range files {
		if list, err := privguard.LoadTerms(file); err == nil { // else reported by words
			words = append(words, list...)
		}
	}
	sc, err := privguard.New(privguard.Config{Literals: words, NoMarkers: true, Vault: realValues{vault.NewSet(vaults...)}})
	if err != nil {
		return nil, fmt.Errorf("prepare the rules: %w", err)
	}
	return sc.Redact, nil
}
