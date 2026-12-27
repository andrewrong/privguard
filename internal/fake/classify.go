package fake

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	passwordRE = regexp.MustCompile(`(?i)passw|pwd`)

	emailRE  = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	linkRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://\S+$`)
	mobileRE = regexp.MustCompile(`^(?:(?:\+|00)?86[ -]?)?1[3-9]\d[ -]?\d{4}[ -]?\d{4}$`)
	e164RE   = regexp.MustCompile(`^\+[1-9](?:[ -]?\d){7,14}$`)
)

// codeWords end the names of the fields that hold account and order numbers.
var codeWords = []string{"id", "account", "acct", "order", "no", "number", "ref"}

// stringClass is the class of the string value of a field. A shape that only
// one kind of value has decides before the field name does, and the name
// decides before a run of digits is read as a date or a number. A field named
// like a password comes first: check-text refuses any other fake there.
func stringClass(field, value string) class {
	if passwordRE.MatchString(field) {
		return password
	}
	if c, ok := shapeClass(value); ok {
		return c
	}
	if slices.Contains(codeWords, strings.ToLower(lastWord(field))) {
		return code
	}
	if _, ok := fixedDigits(value); ok {
		return date
	}
	if numberRE.MatchString(value) {
		return numberClass(value)
	}
	return text
}

func shapeClass(value string) (class, bool) {
	if _, ok := fixedDate(value); ok {
		return date, true
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		if addr.Is4() {
			return ipv4, true
		}
		return ipv6, true
	}
	switch {
	case linkRE.MatchString(value):
		return link, true
	case emailRE.MatchString(value):
		return email, true
	case mobileRE.MatchString(value), e164RE.MatchString(value):
		return phone, true
	}
	return 0, false
}

// field is the name of the field a value belongs to: its own, or for an
// element of an array the name of the array.
func (n *node) field() string {
	for n.parent != nil && n.parent.kind == '[' {
		n = n.parent
	}
	return n.name
}

// lastWord is the last word of a field name written in any case style:
// "accountId", "account_id", "account.ID" and "account id 2" all end in "id".
func lastWord(name string) string {
	runes := []rune(strings.TrimRightFunc(name, func(r rune) bool { return !unicode.IsLetter(r) }))
	start := len(runes)
	for start > 0 && unicode.IsLower(runes[start-1]) {
		start--
	}
	if start == len(runes) { // no lower case at the end: "ID"
		for start > 0 && unicode.IsUpper(runes[start-1]) {
			start--
		}
	} else if start > 0 && unicode.IsUpper(runes[start-1]) {
		start--
	}
	return string(runes[start:])
}
