package fake

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/internal/fieldname"
)

// class is what kind of value a leaf holds; it decides how its fake is written.
type class int

const (
	integer class = iota
	decimal
	text
	date
	email
	ipv4
	ipv6
	link
	phone
	code      // an account or order number
	password  // any string of a field named like a password
	numericID // an account or order number written as a JSON number
)

// fakePhone is the one fake number docs/design.md allows.
const fakePhone = "138" + "0000" + "0000"

// firstID starts the numeric IDs. All have nine digits, whatever the real one
// has, and no other fake number looks like one.
const firstID = 990_000_001

// The forms of the fakes that hold no real value: what generate writes and
// looksFake accepts. A serial has at least six digits.
const (
	mailStart = "user"
	mailEnd   = "@example.com"
	linkStart = "https://example.com/"
	codeStart = "FAKE-"
	textStart = "FAKE-TEXT-"
	// passwordEnd tells the password rule that this is none.
	passwordEnd = " placeholder"

	firstSerial, serials = 100_000, 900_000
)

// docNets are the IPv4 documentation ranges (RFC 5737), hosts addresses each.
var docNets = []string{"192.0.2.", "198.51.100.", "203.0.113."}

const hosts = 254

// original identifies a real value among those of its class.
type original struct {
	class  class
	text   string // of a value that is no number
	number number
}

// faker makes the fake values of one document.
type faker struct {
	seed  int64
	fakes map[original]string
	made  map[class]int // how many values of the class have a fake
}

func newFaker(seed int64) *faker {
	return &faker{seed: seed, fakes: map[original]string{}, made: map[class]int{}}
}

// replace puts a fake value in every leaf of n that holds a value
// and is not kept.
func (f *faker) replace(n *node) {
	if n.kept {
		return
	}
	for _, kid := range n.kids {
		f.replace(kid)
	}
	switch n.kind {
	case '0':
		c := numberClass(string(n.raw))
		if fieldname.IsID(n.field()) {
			c = numericID
		}
		n.raw = []byte(f.value(c, string(n.raw)))
	case '"':
		value := unquote(n.raw)
		if value == "" {
			return
		}
		n.raw = []byte(`"` + f.value(stringClass(n.field(), value), value) + `"`) // no fake needs an escape
	}
}

// value is the fake of the real value: the one it already has, or the next one
// of its class.
func (f *faker) value(c class, real string) string {
	if c == date {
		return anyFixedDate(real)
	}
	key := original{class: c, text: real}
	if c == integer || c == decimal || c == numericID {
		key = original{class: c, number: parseNumber(real)}
	}
	fake, ok := f.fakes[key]
	if !ok {
		fake = f.generate(c, f.made[c])
		f.fakes[key] = fake
		f.made[c]++
	}
	return fake
}

// generate is fake number i (from 0) of class c. The real value is no input.
func (f *faker) generate(c class, i int) string {
	switch c {
	case numericID:
		return strconv.Itoa(firstID + i)
	case integer:
		n, round := f.pick(c, i, 900)
		return strconv.Itoa(100+n) + strings.Repeat("0", round%4)
	case decimal:
		n, round := f.pick(c, i, 810)
		digits := strconv.Itoa(10+n/9) + strconv.Itoa(1+n%9) // never a zero at the end
		point := []int{1, 2, 0}[round%3]
		if point == 0 {
			return "0." + digits
		}
		return digits[:point] + "." + digits[point:]
	case email:
		return mailStart + f.serial(c, i) + mailEnd
	case ipv4:
		n, round := f.pick(c, i, len(docNets)*hosts)
		if round > 0 { // the IPv4 documentation ranges are used up
			return "2001:db8:4::" + strconv.FormatInt(int64(i), 16)
		}
		return docNets[n/hosts] + strconv.Itoa(1+n%hosts)
	case ipv6:
		n, round := f.pick(c, i, 0xffff)
		return fmt.Sprintf("2001:db8::%x:%x", 1+round, 1+n)
	case link:
		return linkStart + f.serial(c, i)
	case phone:
		return fakePhone
	case code:
		return codeStart + f.serial(c, i)
	case password:
		return textStart + f.serial(c, i) + passwordEnd
	default:
		return textStart + f.serial(c, i)
	}
}

// serial is a number of at least six digits, another one for every i.
func (f *faker) serial(c class, i int) string {
	n, round := f.pick(c, i, serials)
	return strconv.Itoa(firstSerial + n + round*serials)
}

// step scatters successive picks. It is a prime that divides no count in use,
// so that count picks in a row are all different.
const step = 7919

// pick chooses one of count candidates for fake number i of class c: a
// different one each time until all are used (one round), then again.
func (f *faker) pick(c class, i, count int) (n, round int) {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d/%d", f.seed, c))
	offset := binary.BigEndian.Uint64(sum[:]) % uint64(count)
	return (int(offset) + i*step) % count, i / count
}

func numberClass(number string) class {
	if strings.ContainsAny(number, ".eE") {
		return decimal
	}
	return integer
}
