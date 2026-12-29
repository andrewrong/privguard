package fake

import (
	"bytes"
	"errors"
	"fmt"
	"index/suffixarray"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/card"
)

// Text returns the plain text input with a fake in the place of each value it
// recognises by its shape: dates and times, IP addresses, email addresses,
// URLs, domains, phone numbers, bank card numbers, UUIDs, hexadecimal strings
// and numbers of more than three significant digits. Every other byte stays as
// it is. A published test card number stays as written; every other card number
// becomes the same published test number.
//
// It does not recognise names of persons, companies or projects, nor any other
// word: a result is not fit to be published because it went through Text. Put
// such words in Options.Scanner, or read the result.
//
// The error is a *Refusal when the result would still hold a replaced value,
// or a rule of Options.Scanner (nil: the built-in rules) matches it: one line
// for each place, with the line number and the kind and never a value. No allow
// marker counts. Input that is not UTF-8, Options.Keep and Options.JSONL are
// plain errors.
//
// It is stable: the interface is only added to.
func Text(input []byte, opt Options) ([]byte, error) {
	rules, err := textRules(input, opt)
	if err != nil {
		return nil, err
	}
	t := readText(input)
	problems := append(t.secrets(rules), t.remaining()...)
	out := t.render(newTextFaker(opt.Seed).fake)
	problems = append(problems, readText(out).problems(rules)...)
	if err := refuseLines(problems); err != nil {
		return nil, err
	}
	return out, nil
}

// CheckText judges a plain text without the input it was made from: nil when
// every value Text would recognise in it is written as Text writes a fake one
// and the rules of Options.Scanner (nil: the built-in ones) match nothing. No
// allow marker counts. Options.Seed is not used.
//
// It proves how the recognised values are written, no more: it does not see the
// names and words Text does not recognise, and a number of at most three
// significant digits passes. The errors are those of Text.
//
// It is stable: the interface is only added to.
func CheckText(data []byte, opt Options) error {
	rules, err := textRules(data, opt)
	if err != nil {
		return err
	}
	return refuseLines(readText(data).problems(rules))
}

// textRules refuses what is no text or has options of JSON, and gives the
// scanner to judge with.
func textRules(data []byte, opt Options) (*privguard.Scanner, error) {
	if len(opt.Keep) > 0 || opt.JSONL {
		return nil, errors.New("a plain text has no fields to keep and is no JSONL")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("the input is not UTF-8 text")
	}
	if opt.Scanner != nil {
		return opt.Scanner.Strict(), nil
	}
	rules, err := privguard.New(privguard.Config{NoMarkers: true})
	if err != nil {
		return nil, fmt.Errorf("load the rules: %w", err)
	}
	return rules, nil
}

// lineProblem is a kind of value on a line that stops the output.
type lineProblem struct {
	line int // from 1
	what string
}

// refuseLines turns problems into an error, in the order of the lines.
func refuseLines(problems []lineProblem) error {
	slices.SortStableFunc(problems, func(a, b lineProblem) int { return a.line - b.line })
	var lines []string
	seen := map[lineProblem]bool{}
	for _, p := range problems {
		if !seen[p] {
			seen[p] = true
			lines = append(lines, fmt.Sprintf("line %d: %s", p.line, p.what))
		}
	}
	return newRefusal(lines[:min(len(lines), maxProblems)], len(lines))
}

// plainText is a text by its lines, and the values in each.
type plainText struct {
	lines []string
	spans [][]span
}

func readText(data []byte) plainText {
	t := plainText{lines: strings.Split(string(data), "\n")}
	t.spans = make([][]span, len(t.lines))
	for i, line := range t.lines {
		t.spans[i] = spansOf(line)
	}
	return t
}

// render writes the text with what fake gives in the place of each value.
func (t plainText) render(fake func(s span, text string) string) []byte {
	var out bytes.Buffer
	for i, line := range t.lines {
		if i > 0 {
			out.WriteByte('\n')
		}
		pos := 0
		for _, s := range t.spans[i] {
			out.WriteString(line[pos:s.start])
			out.WriteString(fake(s, line[s.start:s.end]))
			pos = s.end
		}
		out.WriteString(line[pos:])
	}
	return out.Bytes()
}

// problems are the values that are not written as fakes, and what the rules
// match.
func (t plainText) problems(rules *privguard.Scanner) []lineProblem {
	var found []lineProblem
	for i, line := range t.lines {
		for _, s := range t.spans[i] {
			if !s.looksFake(line[s.start:s.end]) {
				found = append(found, lineProblem{i + 1, s.class.kind()})
			}
		}
	}
	for _, f := range rules.ScanText("text", strings.Join(t.lines, "\n")) {
		found = append(found, lineProblem{f.Line, f.Kind})
	}
	return found
}

// secrets are the credentials in the text outside its URLs and email
// addresses, which are replaced whole. A replaced number inside a credential
// would hide the rest of it from the rules, so they are looked for before.
func (t plainText) secrets(rules *privguard.Scanner) []lineProblem {
	f := newTextFaker(0)
	text := t.render(func(s span, text string) string {
		if s.class == link || s.class == email {
			return f.fake(s, text)
		}
		return text
	})
	var found []lineProblem
	for _, hit := range rules.ScanText("text", string(text)) {
		if hit.Rule == privguard.RuleSecrets {
			found = append(found, lineProblem{hit.Line, hit.Kind})
		}
	}
	return found
}

// keptNumberRE is a number, a decimal or a dotted row of numbers in what stays.
var keptNumberRE = regexp.MustCompile(`\d+(?:\.\d+)*`)

// remaining are the replaced values that what stays of the text still holds:
// strings of minContained characters, and numbers.
func (t plainText) remaining() []lineProblem {
	texts, numbers := map[string]class{}, map[number]class{}
	var kept []byte // what stays, its pieces separated by a byte no text holds
	var ends, lineOf []int
	keep := func(piece string, line int) {
		if piece != "" {
			kept = append(append(kept, piece...), 0xff)
			ends, lineOf = append(ends, len(kept)), append(lineOf, line)
		}
	}
	for i, line := range t.lines {
		pos := 0
		for _, s := range t.spans[i] {
			text := line[s.start:s.end]
			keep(line[pos:s.start], i+1)
			pos = s.end
			switch {
			case s.looksFake(text):
			case s.class == integer || s.class == decimal:
				numbers[numberIn(text)] = s.class
			case utf8.RuneCountInString(text) >= minContained:
				texts[text] = s.class
			}
		}
		keep(line[pos:], i+1)
	}
	var found []lineProblem
	hold := func(at int, c class) {
		line := lineOf[sort.SearchInts(ends, at+1)]
		found = append(found, lineProblem{line, c.kind() + ", replaced elsewhere"})
	}
	if len(texts) > 0 {
		index := suffixarray.New(kept)
		for text, c := range texts {
			for _, at := range index.Lookup([]byte(text), maxProblems) {
				hold(at, c)
			}
		}
	}
	if len(numbers) > 0 {
		for _, m := range keptNumberRE.FindAllIndex(kept, -1) {
			row := string(kept[m[0]:m[1]])
			parts := strings.Split(row, ".")
			if len(parts) == 2 {
				parts = append(parts, row)
			}
			for _, part := range parts {
				if c, ok := numbers[parseNumber(part)]; ok {
					hold(m[0], c)
				}
			}
		}
	}
	return found
}

// kind names a class in a message.
func (c class) kind() string {
	switch c {
	case date:
		return "date"
	case email:
		return "email"
	case ipv4:
		return "ipv4"
	case ipv6:
		return "ipv6"
	case link:
		return "url"
	case phone:
		return "phone"
	case host:
		return "domain"
	case uuid:
		return "uuid"
	case hexadecimal:
		return "hex"
	case cardNumber:
		return "card-number" // as the card rule names it
	}
	return "number"
}

// looksFake reports whether text, the value of s, is what Text writes there.
func (s span) looksFake(text string) bool {
	switch s.class {
	case date:
		return text == s.fixed
	case ipv4, ipv6:
		return fakeAddress(text)
	case email:
		return mailFakeRE.MatchString(text)
	case link:
		return linkFakeRE.MatchString(text)
	case phone:
		return text == fakePhone
	case host:
		return hostFakeRE.MatchString(text)
	case uuid:
		return uuidFakeRE.MatchString(text)
	case hexadecimal:
		return hexFakeRE.MatchString(text)
	case cardNumber:
		return card.Published(text)
	}
	return fakeID(text)
}

// The forms of the fakes only Text writes. A serial of zeros stands for a UUID
// or a hexadecimal string: of three digits, for those are no data in a text,
// or with an "a" before more.
const (
	hostStart = "host"
	hostEnd   = ".example.com"
	zeroUUID  = "00000000-0000-0000-0000-"
	uuidEnd   = 12

	maxPlain  = 999
	maxSerial = 99_999 // the most a string of eight characters holds
)

// textFaker makes the fake values of one text.
type textFaker struct {
	faker *faker
	order map[original]int // which value of its class each one is, from 0
}

func newTextFaker(seed int64) textFaker {
	return textFaker{faker: newFaker(seed), order: map[original]int{}}
}

// fake is the fake of the value text of s.
func (f textFaker) fake(s span, text string) string {
	switch s.class {
	case date:
		return s.fixed
	case phone:
		return fakePhone
	case cardNumber:
		if card.Published(text) {
			return text
		}
		return fakeCard
	case integer:
		return strconv.Itoa(firstID + f.index(original{class: integer, number: numberIn(text)}))
	case decimal:
		return f.faker.generate(decimal, f.index(original{class: decimal, number: numberIn(text)}))
	case ipv4: // used again when they run out: an IPv6 one could not stand before a port
		return f.faker.generate(ipv4, f.index(original{class: ipv4, text: text})%(len(docNets)*hosts))
	case ipv6:
		if addr, err := netip.ParseAddr(text); err == nil {
			text = addr.String()
		}
	case host, uuid, hexadecimal:
		text = strings.ToLower(text)
	}
	i := f.index(original{class: s.class, text: text})
	switch s.class {
	case host:
		return hostStart + f.faker.serial(host, i) + hostEnd
	case uuid:
		return zeroUUID + zeroPadded(strconv.Itoa(i+1), uuidEnd)
	case hexadecimal:
		serial := strconv.Itoa(i%maxSerial + 1)
		if i%maxSerial >= maxPlain {
			serial = "a" + serial
		}
		return zeroPadded(serial, len(text))
	}
	return f.faker.generate(s.class, i)
}

// index is which of the values of its class v is, in the order they appear.
func (f textFaker) index(v original) int {
	i, ok := f.order[v]
	if !ok {
		i = f.faker.made[v.class]
		f.order[v] = i
		f.faker.made[v.class]++
	}
	return i
}

func zeroPadded(serial string, length int) string {
	return strings.Repeat("0", length-len(serial)) + serial
}
