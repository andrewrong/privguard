// Package card knows how a bank card number is written: the first digits, the
// length, the grouping and the Luhn check digit of a card scheme. The scanner
// and the faker of plain text read card numbers with it.
package card

import "regexp"

// Starts finds where a number may start: every written form of a card number
// starts with four digits or more.
var Starts = regexp.MustCompile(`\d{4,}`)

// schemes are the first digits, from low to high, of the numbers of
// min to max digits.
var schemes = []struct {
	low, high string
	min, max  int
}{
	{"62", "62", 16, 19},     // UnionPay
	{"4", "4", 16, 16},       // Visa
	{"51", "55", 16, 16},     // Mastercard
	{"2221", "2720", 16, 16}, // Mastercard
	{"34", "34", 15, 15},     // American Express
	{"37", "37", 15, 15},     // American Express
	{"3528", "3589", 16, 16}, // JCB
	{"300", "305", 14, 14},   // Diners Club
	{"36", "36", 14, 14},     // Diners Club
	{"38", "39", 14, 14},     // Diners Club
	{"6011", "6011", 16, 16}, // Discover
	{"644", "649", 16, 16},   // Discover
	{"65", "65", 16, 16},     // Discover
}

// published reports a published test number of a payment provider. The list is
// fixed (docs/design.md); no configuration changes it.
func published(digits string) bool {
	switch digits {
	case "4111111111111111", "4012888888881881", "4242424242424242", "4000056655665556",
		"5555555555554444", "2223003122003222", "5200828282828210", "5105105105105100",
		"378282246310005", "371449635398431",
		"6011111111111117", "6011000990139424", "6011981111111113",
		"36227206271667", "3566002020360505", "3530111333300000",
		"6200000000000005", "6200000000000047", "6205500000000000004":
		return true
	}
	return false
}

// layouts are the ways a card number is written: the sizes of its groups,
// 0 standing for the rest. nil is all digits together.
func layouts() [][]int {
	return [][]int{
		{4, 4, 4, 4, 0}, // 17 to 19 digits
		{6, 0},          // 17 to 19 digits
		{4, 4, 4, 4},    // 16 digits
		{4, 6, 5},       // American Express
		{4, 6, 4},       // Diners Club
		nil,
	}
}

// Published reports that text is a published test number, written together or
// in one of the groupings of a card number.
func Published(text string) bool {
	end, test, _ := Read(text, 0)
	return test && end == len(text)
}

// Read reads the card number that starts at the digits at s of line: a
// published test number, or else the longest of the ways to read another one
// there. It returns where the number ends. What follows a published number is
// not part of it.
func Read(line string, s int) (end int, test, ok bool) {
	for _, layout := range layouts() {
		e, digits, ok := readLayout(line, s, layout)
		if !ok || !standsFree(line, s, e) {
			continue
		}
		if published(digits) {
			return e, true, true
		}
		if e > end && isCard(digits) {
			end = e
		}
	}
	return end, false, end > 0
}

// readLayout reads at s a number written in layout, its groups joined by one and
// the same space or hyphen. It returns where it ends and its digits.
func readLayout(line string, s int, layout []int) (int, string, bool) {
	group := func(from int) int {
		e := from
		for e < len(line) && isDigit(line[e]) {
			e++
		}
		return e
	}
	e := group(s)
	if layout == nil {
		return e, line[s:e], true
	}
	if e-s != layout[0] || e >= len(line) || line[e] != ' ' && line[e] != '-' {
		return 0, "", false
	}
	sep, digits := line[e], line[s:e]
	for i, size := range layout[1:] {
		if e >= len(line) || line[e] != sep {
			return 0, "", false
		}
		from := e + 1
		e = group(from)
		n := e - from
		switch {
		case size > 0 && n != size:
			return 0, "", false
		// The rest of 4-4-4-4 is 1 to 3 digits; after 6 it makes 17 to 19.
		case size == 0 && (i == 0 && (n < 11 || n > 13) || i > 0 && (n < 1 || n > 3)):
			return 0, "", false
		}
		digits += line[from:e]
	}
	return e, digits, true
}

func isCard(digits string) bool {
	for _, c := range schemes {
		first := digits[:min(len(c.low), len(digits))]
		if len(digits) >= c.min && len(digits) <= c.max && first >= c.low && first <= c.high {
			return luhn(digits)
		}
	}
	return false
}

// luhn reports that the last digit is the check digit of the others.
func luhn(digits string) bool {
	sum := 0
	for i := range len(digits) {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// standsFree reports that line[s:e] is no part of a longer word, of a decimal
// or of numbers and words joined by hyphens (a UUID, a serial number).
func standsFree(line string, s, e int) bool {
	at := func(i int) byte {
		if i < 0 || i >= len(line) {
			return 0
		}
		return line[i]
	}
	word := func(c byte) bool { return isAlnum(c) || c == '_' }
	if word(at(s-1)) || word(at(e)) {
		return false
	}
	if at(s-1) == '.' && isDigit(at(s-2)) || at(e) == '.' && isDigit(at(e+1)) {
		return false
	}
	return !(at(s-1) == '-' && isAlnum(at(s-2)) || at(e) == '-' && isAlnum(at(e+1)))
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isAlnum(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
