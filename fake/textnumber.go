package fake

import (
	"regexp"
	"slices"
	"strings"
)

// Numbers inside a text: only those of more than three significant digits, for
// nothing tells a shorter one from the numbers of the text itself.

const (
	keptDigits = 3
	// longPart is from how many digits a number counts in a dotted version or
	// behind a letter: "10.0.19045" and "ISO8601" stay, "acct81234567" does not.
	longPart = 6
)

var (
	numberInTextRE = regexp.MustCompile(`(` + pointGroups + `)|(\d+(?:\.\d+){2,})` +
		`|(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?:[eE][+-]?\d+)?`)
	plainNumberRE = regexp.MustCompile(`^\d+(?:\.\d+)?(?:[eE][+-]?\d+)?`)
	pointGroupsRE = regexp.MustCompile(`^` + pointGroups + `$`)
	wordRE        = regexp.MustCompile(`^[0-9A-Za-z]*`)
	currencyRE    = regexp.MustCompile(`(?:^|[^A-Za-z])(?:USDT?|CNY|CNH|RMB|EUR|GBP|JPY|HKD|KRW|TWD|SGD|AUD|CAD|CHF|INR|BTC|ETH)$`)
)

// pointGroups is a number with points between the thousands and a comma before
// the fraction.
const pointGroups = `\d{1,3}(?:\.\d{3}){2,},\d{1,2}`

// numberSpan takes a number of more than keptDigits significant digits. The
// span it refuses is what to skip.
func numberSpan(w window, m []int) (span, bool) {
	s := span{start: m[0], end: m[1], class: integer}
	switch {
	case m[2] >= 0 && !isDigit(w.at(s.end)) && !w.afterPoint(s.start):
		s.class = decimal
		return s, true
	case w.afterPoint(s.start): // one of a dotted row
		s.end = w.digitsEnd(s.start)
	case m[2] >= 0:
		s.end = w.digitsEnd(s.start)
	case m[4] >= 0:
		if !hasLongPart(w.text[s.start:s.end]) {
			return s, false // a version
		}
		s.end = w.digitsEnd(s.start)
	case w.listed(s):
		s.end = s.start + len(plainNumberRE.FindString(w.text[s.start:w.to]))
	}
	if w.at(s.start-1) == '.' && s.start-1 > w.from && !isAlnum(w.at(s.start-2)) && w.at(s.start-2) != '.' {
		s.start-- // .12345
	}
	text := w.text[s.start:s.end]
	s.class = numberClass(text)
	if len(parseNumber(text).digits) <= keptDigits || !w.numberStands(s) {
		return s, false
	}
	// With a plus sign before it the fake of an integer reads as a phone number.
	if s.class == integer && w.at(s.start-1) == '+' && s.start > w.from && !isAlnum(w.at(s.start-2)) &&
		w.at(s.start-2) != '.' {
		s.start--
	}
	return s, true
}

// hasLongPart reports a run of longPart digits in a number, separators between
// thousands ignored.
func hasLongPart(number string) bool {
	return slices.ContainsFunc(strings.Split(strings.ReplaceAll(number, ",", ""), "."),
		func(part string) bool { return len(part) >= longPart })
}

// listed reports that the commas in s stand between the values of a row and
// not between thousands: another value is joined to it by a comma.
func (w window) listed(s span) bool {
	return strings.Contains(w.text[s.start:s.end], ",") &&
		(w.at(s.start-1) == ',' && isAlnum(w.at(s.start-2)) || w.at(s.end) == ',' && isDigit(w.at(s.end+1)))
}

// numberStands reports that s is a number and no part of a name: it may have a
// currency before it and a unit behind it, and a long one any letter.
func (w window) numberStands(s span) bool {
	before := w.text[max(0, s.start-5):s.start]
	if strings.HasSuffix(strings.ToLower(before), "0x") {
		return false // too short for hexSpan
	}
	if hasLongPart(w.text[s.start:s.end]) {
		return true
	}
	if isLetter(w.at(s.start-1)) && !currencyRE.MatchString(before) {
		return false
	}
	unit := wordRE.FindString(w.text[s.end:])
	return !strings.ContainsAny(unit, digits) &&
		(len(unit) <= 2 || s.class == decimal || strings.Trim(unit, "abcdefABCDEF") != "")
}

// numberIn is the number text is, without its sign.
func numberIn(text string) number {
	if pointGroupsRE.MatchString(text) {
		text = strings.Replace(strings.ReplaceAll(text, ".", ""), ",", ".", 1)
	}
	return parseNumber(strings.TrimPrefix(text, "+"))
}
