package fake

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/internal/fieldname"
)

// What generate and anyFixedDate write, form by form, for the self-check and
// Check. Nothing wider passes: a form has no room for a real value.

// serialForm is what serial writes: the input holds too few values for more
// than one digit over the six.
const serialForm = `[1-9]\d{5,6}`

var (
	codeRE     = regexp.MustCompile(`^` + codeStart + serialForm + `$`)
	textRE     = regexp.MustCompile(`^` + textStart + serialForm + `$`)
	passFakeRE = regexp.MustCompile(`^` + textStart + serialForm + passwordEnd + `$`)
	mailFakeRE = regexp.MustCompile(`^` + mailStart + serialForm + mailEnd + `$`)
	linkFakeRE = regexp.MustCompile(`^` + linkStart + serialForm + `$`)

	// The forms only Text writes.
	hostFakeRE = regexp.MustCompile(`^` + hostStart + serialForm + hostEnd + `$`)
	uuidFakeRE = regexp.MustCompile(`^0{8}-0{4}-0{4}-0{4}-0{5}\d{7}$`)
	hexFakeRE  = regexp.MustCompile(`^0{5,}[1-9]\d{0,2}$|^0{2,}a[1-9]\d{3,4}$`)

	// An integer is three digits and zeros; a decimal is three digits, the
	// last none of them zero, with the point at one of three places.
	integerRE = regexp.MustCompile(`^[1-9]\d{2}0{0,` + strconv.Itoa(maxZeros) + `}$`)
	decimalRE = regexp.MustCompile(`^(?:[1-9]\.\d[1-9]|[1-9]\d\.[1-9]|0\.[1-9]\d[1-9])$`)

	// zeroRE is a zero that stays as it is (see zeroFake).
	zeroRE = regexp.MustCompile(`^0(?:\.0{1,8})?$`)

	// numericIDRE is the form of the fake of a numeric ID; the one before
	// firstID has it too and is none.
	numericIDRE = regexp.MustCompile(`^99\d{7}$`)

	ipv6Prefix = netip.MustParsePrefix(ipv6Range)
)

// looksFake reports whether the leaf is written as the fake of its field is.
func (n *node) looksFake() bool {
	value, field := n.value(), n.field()
	if n.kind == '"' {
		return fakeString(field, value)
	}
	if fieldname.IsID(field) {
		return fakeID(value)
	}
	return fakeNumber(value)
}

// fakeID reports the form of the fake of a numeric ID.
func fakeID(value string) bool {
	return numericIDRE.MatchString(value) && value != strconv.Itoa(firstID-1)
}

// fakeString follows stringClass: a field named like a password comes first,
// then the shapes, then the name, and only then digits and other text.
func fakeString(field, value string) bool {
	switch {
	case value == "":
		return true
	case passwordRE.MatchString(field):
		return passFakeRE.MatchString(value)
	case fakeShape(value):
		return true
	case fieldname.IsID(field):
		return codeRE.MatchString(value)
	}
	return textRE.MatchString(value) || anyFixedDate(value) == value || fakeNumber(value)
}

// fakeShape reports the fakes of the values their shape alone tells.
func fakeShape(value string) bool {
	if fixed, ok := fixedDate(value); ok {
		return fixed == value
	}
	return value == fakePhone || mailFakeRE.MatchString(value) || linkFakeRE.MatchString(value) || fakeAddress(value)
}

func fakeNumber(value string) bool {
	return zeroRE.MatchString(value) || integerRE.MatchString(value) || decimalRE.MatchString(value)
}

// fakeAddress reports an address of a documentation range that generate
// writes, written as it writes it.
func fakeAddress(value string) bool {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" || addr.String() != value {
		return false
	}
	if addr.Is4() {
		dot := strings.LastIndexByte(value, '.')
		last := addr.As4()[3]
		return slices.Contains(docNets, value[:dot+1]) && last >= 1 && int(last) <= hosts
	}
	b := addr.As16()
	// 2001:db8:<net>:0:0:0:<high>:<low>
	net := binary.BigEndian.Uint16(b[4:])
	high, low := binary.BigEndian.Uint16(b[12:]), binary.BigEndian.Uint16(b[14:])
	if !ipv6Prefix.Contains(addr) || !slices.Equal(b[6:12], make([]byte, 6)) {
		return false
	}
	switch net {
	case 0: // of an IPv6 value
		return high >= 1 && low >= 1
	case overflowNet: // of an IPv4 value
		return int(binary.BigEndian.Uint32(b[12:])) >= len(docNets)*hosts
	}
	return false
}
