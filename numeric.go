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
// words with the same one, case aside, match the same text. In a word that is
// not UTF-8 each run of bad bytes reads as U+FFFD: it has no pattern of its
// own, and compiling it would panic with the word in the message.
func TermPattern(word string) string {
	return termRE(strings.ToValidUTF8(word, "\uFFFD")).String()
}

// termRE is the case-insensitive pattern of one word of the terms list. Where
// the word may begin and end is for boundaryOf.
func termRE(word string) *regexp.Regexp {
	body := regexp.QuoteMeta(word)
	if m := numericWordRE.FindStringSubmatch(word); m != nil {
		if d := digitsOf(m[1]); len(d) >= minNumericDigits {
			body = `(?:(?:\+|00)?86[ ,-]?)?` + strings.Join(strings.Split(d, ""), `[ ,-]?`) + regexp.QuoteMeta(m[2])
		}
	}
	return regexp.MustCompile(`(?i)(` + body + `)`)
}

// termRule is the rule of one word of the terms list.
func termRule(word string) rule {
	b := boundaryOf(word)
	return rule{rule: RuleIdentity, kind: KindTerm, re: termRE(word), long: longWord(word),
		keep:  b.stands,
		retry: func(line string, s, e int) bool { return !b.stands(line, s, e) }}
}
