package privguard

import (
	"regexp"
	"strings"

	"github.com/andrewrong/privguard/internal/escape"
)

// The phone rule (P2): mainland China mobile numbers, with or without the
// country code, written together or in 3-4-4 groups with spaces or dashes; and
// international numbers in E.164 form, which start with "+". A number that is
// part of a longer word or dotted number (hash, id, timestamp, version) is not
// one. A line with escapes is read twice, with each escape as a separator
// (internal/escape) and as written.

const phoneKind = "phone"

// mobileLen is the length of a mobile number written together, without the
// country code.
const mobileLen = 11

// mobileCore matches the eleven digits of a mainland mobile number.
const mobileCore = `1[3-9]\d[ -]?\d{4}[ -]?\d{4}`

var (
	mobileRE = regexp.MustCompile(`(?:(?:\+|00)?86[ -]?)?` + mobileCore)
	e164RE   = regexp.MustCompile(`\+[1-9](?:\d{7,14}|\d{0,3}(?:[ -]\d{1,12}){1,5})`)
)

// fakePhone is the one documented fake number that never counts: 138 0000 0000
// (also with the country code and with separators). It is split here only so
// that it reads as the documented value and not as a sample to copy.
const fakePhone = "138" + "0000" + "0000"

func phoneRules() []rule {
	return []rule{
		{rule: RuleIdentity, kind: phoneKind, re: mobileRE, pre: hasPhoneDigits, keep: keepPhone, retry: partOfLonger, read: escape.BeforeNumber, published: publishedPhone, except: amountValues},
		{rule: RuleIdentity, kind: phoneKind, re: e164RE, pre: contains("+"), keep: keepE164, retry: partOfLonger, read: escape.BeforeNumber, published: publishedE164, span: e164Span},
	}
}

// hasPhoneDigits: every mobile number holds four adjacent digits.
func hasPhoneDigits(s string) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			run = 0
		} else if run++; run == 4 {
			return true
		}
	}
	return false
}

func isAlnum(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// standsAlone reports that line[s:e] is not part of a longer word or dotted
// number.
func standsAlone(line string, s, e int) bool {
	if s > 0 && (isAlnum(line[s-1]) || line[s-1] == '.') {
		return false
	}
	if e < len(line) && (isAlnum(line[e]) || line[e] == '.' && e+1 < len(line) && isDigit(line[e+1])) {
		return false
	}
	return true
}

// partOfLonger reports a candidate that does not stand alone. The number that
// counts may start inside it: digits in front that look like the start of a
// number must not take it along.
func partOfLonger(line string, s, e int) bool { return !standsAlone(line, s, e) }

func digitsOf(s string) string {
	return strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, s)
}

func isFakePhone(digits string) bool {
	return strings.TrimPrefix(strings.TrimPrefix(digits, "00"), "86") == fakePhone
}

func keepPhone(line string, s, e int) bool {
	return standsAlone(line, s, e) && !isFakePhone(digitsOf(line[s:e]))
}

// publishedPhone is the fake number as a match of a phone rule.
func publishedPhone(line string, m []int) (int, int, bool) {
	return m[0], m[1], standsAlone(line, m[0], m[1]) && isFakePhone(digitsOf(line[m[0]:m[1]]))
}

// keepE164 also bounds the digit count: 8 to 15 written together, 10 to 15 in
// groups (shorter grouped runs are arithmetic more often than numbers).
func keepE164(line string, s, e int) bool {
	d := digitsOf(line[s:e])
	least := 8
	if len(d) != e-s-1 {
		least = 10
	}
	return len(d) >= least && len(d) <= 15 && keepPhone(line, s, e)
}
