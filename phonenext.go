package privguard

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/internal/card"
	"github.com/andrewrong/privguard/internal/escape"
)

// An international number takes every group of digits behind it, those of the
// value that follows included: an address, another phone or a card, after one
// space or hyphen. The number then ends in front of that value.

var (
	nextIPv4RE   = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}`)
	nextMobileRE = regexp.MustCompile(`^(?:(?:\+|00)?86[ -]?)?` + mobileCore)
)

// valueStarts reports that rest begins with an address, a mobile number or a
// card number.
func valueStarts(rest string) bool {
	if a := nextIPv4RE.FindString(rest); a != "" && standsAlone(rest, 0, len(a)) && octets(a) {
		return true
	}
	if m := nextMobileRE.FindString(rest); m != "" && standsAlone(rest, 0, len(m)) {
		return true
	}
	if rest == "" || !isDigit(rest[0]) {
		return false
	}
	_, test, ok := card.Read(rest, 0)
	return test || ok
}

// octets reports that no part of the dotted address is above 255.
func octets(address string) bool {
	for _, o := range strings.Split(address, ".") {
		if n, err := strconv.Atoi(o); err != nil || n > 255 {
			return false
		}
	}
	return true
}

// numberEnd is where the international number of line[s:e] ends: before the
// first value that follows a part of it long enough to be a number, else at e.
func numberEnd(line string, s, e int) int {
	for i := s + 1; i < e && i+1 < len(line); i++ {
		if (line[i] == ' ' || line[i] == '-') && keepE164(line, s, i) && valueStarts(line[i+1:]) {
			return i
		}
	}
	return e
}

func e164Span(line string, m []int) (int, int, bool) {
	return m[0], numberEnd(line, m[0], m[1]), true
}

func publishedE164(line string, m []int) (int, int, bool) {
	return publishedPhone(line, []int{m[0], numberEnd(line, m[0], m[1])})
}

// beforeCard is the reading of the card rule: escapes blanked, and the hyphen
// between an international number and a card, which would make them one word.
func beforeCard(line string) string {
	seen := escape.BeforeNumber(line)
	if !strings.Contains(seen, "+") {
		return seen
	}
	out := []byte(seen)
	for _, m := range e164RE.FindAllStringIndex(seen, -1) {
		if i := numberEnd(seen, m[0], m[1]); i < len(seen) && seen[i] == '-' && keepE164(seen, m[0], i) {
			out[i] = '\x01'
		}
	}
	return string(out)
}
