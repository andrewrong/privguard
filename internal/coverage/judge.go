// Package coverage measures what the entry points of privguard catch, type of
// private content by way out, with cases of its own. It is not part of the
// exam of "selftest" and is not built into the privguard command.
package coverage

import (
	"strings"
	"unicode"
)

// Outcome is what became of the value of a case at one way out.
type Outcome string

const (
	// Blocked: the check refused the line of the value.
	Blocked Outcome = "blocked"
	// Masked: the text goes out, and the value is not in it.
	Masked Outcome = "masked"
	// Miss: the value goes out.
	Miss Outcome = "miss"
)

// Judge is the outcome for value: refused says the check refused its line,
// sent is what goes out of that line otherwise.
func Judge(refused bool, sent, value string) Outcome {
	switch {
	case refused:
		return Blocked
	case holds(sent, value):
		return Miss
	}
	return Masked
}

// holds reports whether text has value, as written or with the spaces, commas
// and dashes of both left out.
func holds(text, value string) bool {
	return strings.Contains(text, value) || strings.Contains(squeeze(text), squeeze(value))
}

func squeeze(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Pd, r) || r == ',' || r == '，' {
			return -1
		}
		return r
	}, s)
}
