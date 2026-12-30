package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/andrewrong/privguard"
)

// finders finds the values that any of several vaults finds.
type finders []privguard.ValueFinder

func (f finders) FindValues(line string) [][2]int {
	var out [][2]int
	for _, v := range f {
		out = append(out, v.FindValues(line)...)
	}
	return out
}

// masker masks what compare prints of names: the matches of the built-in rules,
// of every words list and of the vaults of all homes, since a name that one side
// passes may hold what the other one hides. A list or vault that cannot be read
// is left out: the check that needs it fails.
func masker(homes ...string) (*privguard.Scanner, error) {
	var words []string
	var vaults finders
	for _, home := range homes {
		if home == "" {
			continue
		}
		lists, _ := os.ReadDir(filepath.Join(home, "words")) // none: no words
		for _, l := range lists {
			terms, err := privguard.LoadTerms(filepath.Join(home, "words", l.Name()))
			if err == nil && strings.HasSuffix(l.Name(), ".txt") {
				words = append(words, terms...)
			}
		}
		if v, err := privguard.LoadVault(home); err == nil {
			vaults = append(vaults, v)
		}
	}
	return privguard.New(privguard.Config{Literals: words, NoMarkers: true, Vault: vaults})
}

var lineNumber = regexp.MustCompile(`(:\d+)?$`)

// commitLabel is what stands for a commit or its message where a finding names
// a file. It holds nothing to mask. A file may be named "commit:..." too, so
// only a full id makes a label.
var commitLabel = regexp.MustCompile(`^commit:([0-9a-f]{40}|[0-9a-f]{64})( message)?$`)

// maskPlace masks the name in "file", "file:line" or "file:line: kind [rule]"
// of a finding.
func maskPlace(mask *privguard.Scanner, place string) string {
	rest := ""
	if i := strings.LastIndex(place, ": "); i >= 0 && strings.HasSuffix(place, "]") {
		place, rest = place[:i], place[i:]
	}
	at := lineNumber.FindStringIndex(place)[0]
	if commitLabel.MatchString(place[:at]) {
		return place + rest
	}
	return mask.Redact(place[:at]) + place[at:] + rest
}
