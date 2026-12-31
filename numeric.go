package privguard

import (
	"regexp"
	"strings"
	"unicode/utf8"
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
	if digits, decimals, ok := numberOf(word); ok {
		body = `(?:(?:\+|00)?86` + separator + `)?` + writtenNumber(digits, decimals)
	}
	return regexp.MustCompile(`(?i)(` + body + `)`)
}

// separator is what may stand between two digits of a numeric word; "-" is the
// last of numberSeparators, so it is itself.
const separator = "[" + numberSeparators + "]?"

// writtenNumber is the expression of a number without a country code.
func writtenNumber(digits, decimals string) string {
	return strings.Join(strings.Split(digits, ""), separator) + regexp.QuoteMeta(decimals)
}

// bareSpan is the span of a match of a numeric word: the match, or where that is
// refused, the number read without a country code at the same start, if that
// stands. A word of repeated "86" reads both ways.
func bareSpan(digits, decimals string, b boundary) func(string, []int) (int, int, bool) {
	bare := regexp.MustCompile(`^(?:` + writtenNumber(digits, decimals) + `)`)
	return func(line string, m []int) (int, int, bool) {
		s, e := m[2], m[3]
		if !b.stands(line, s, e) {
			if loc := bare.FindStringIndex(line[s:]); loc != nil && b.stands(line, s, s+loc[1]) {
				e = s + loc[1]
			}
		}
		return s, e, true
	}
}

// numberOf is the digits and the decimals of a word that is matched however it
// is written; no other word is ok.
func numberOf(word string) (digits, decimals string, ok bool) {
	m := numericWordRE.FindStringSubmatch(word)
	if m == nil {
		return "", "", false
	}
	digits = digitsOf(m[1])
	return digits, m[2], len(digits) >= minNumericDigits
}

// termRule is the rule of one word of the terms list.
func termRule(word string) rule {
	b := boundaryOf(word)
	needle := foldCase(word)
	digits, decimals, numeric := numberOf(word)
	r := rule{rule: RuleIdentity, kind: KindTerm, re: termRE(word), long: longWord(word), numeric: numeric,
		keep:  b.stands,
		retry: func(line string, s, e int) bool { return !b.stands(line, s, e) },
		// The expression reads a bad byte as U+FFFD, one byte at a time.
		wholeRuns: strings.ContainsRune(word, utf8.RuneError)}
	if numeric {
		needle = digits + decimals
		r.span = bareSpan(digits, decimals, b)
		// A shortened match may hide one starting inside the longer reading,
		// as a refused one does.
		r.retry = func(line string, s, e int) bool {
			loc := r.re.FindStringIndex(line[s:])
			return !b.stands(line, s, e) || loc != nil && s+loc[1] != e
		}
	}
	r.needle = needle
	return r
}

// badRuns is [s,e) of line, widened to the whole run of bytes that are not
// UTF-8 where it begins or ends inside one, so that none is left cut.
func badRuns(line string, s, e int) (int, int) {
	bad := func(r rune, n int) bool { return r == utf8.RuneError && n == 1 }
	if bad(utf8.DecodeRuneInString(line[s:e])) {
		for bad(utf8.DecodeLastRuneInString(line[:s])) {
			s--
		}
	}
	if bad(utf8.DecodeLastRuneInString(line[s:e])) {
		for bad(utf8.DecodeRuneInString(line[e:])) {
			e++
		}
	}
	return s, e
}
