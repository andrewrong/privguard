package privguard

import (
	"regexp"
	"strings"
)

// A numeric word of the terms list (an amount, an account or phone number) is
// matched however it is written: thousands separators, spaces, dashes and a
// "+86" prefix are ignored on both sides. Other words are matched as written.

// minNumericDigits: below this a "number" matches too much to be re-spelled.
const minNumericDigits = 4

var numericWordRE = regexp.MustCompile(`^(?:\+86[ -]?)?([0-9][0-9 ,-]*)(\.[0-9]+)?$`)

// TermPattern is the expression a word of the terms list is matched with: two
// words with the same one, case aside, match the same text.
func TermPattern(word string) string { return termRE(word).String() }

// termRE is the pattern of one word of the terms list: a case-insensitive
// whole-word match, group 1 being the match.
func termRE(word string) *regexp.Regexp {
	body := regexp.QuoteMeta(word)
	if m := numericWordRE.FindStringSubmatch(word); m != nil {
		if d := digitsOf(m[1]); len(d) >= minNumericDigits {
			body = `(?:(?:\+|00)?86[ ,-]?)?` + strings.Join(strings.Split(d, ""), `[ ,-]?`) + regexp.QuoteMeta(m[2])
		}
	}
	return regexp.MustCompile(`(?i)(?:^|[^\w])(` + body + `)(?:$|[^\w])`)
}
