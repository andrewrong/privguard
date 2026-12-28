package fake

import (
	"net/netip"
	"regexp"

	"github.com/andrewrong/privguard/internal/fieldname"
)

var (
	passwordRE = regexp.MustCompile(`(?i)passw|pwd`)

	emailRE  = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	linkRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://\S+$`)
	mobileRE = regexp.MustCompile(`^(?:(?:\+|00)?86[ -]?)?1[3-9]\d[ -]?\d{4}[ -]?\d{4}$`)
	e164RE   = regexp.MustCompile(`^\+[1-9](?:[ -]?\d){7,14}$`)
)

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
	if fieldname.IsID(field) {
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
