package fake

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/andrewrong/privguard/internal/card"
	"github.com/andrewrong/privguard/internal/lookalike"
)

// What Text replaces and CheckText judges: the places of a line that are data
// by their shape. Both use spansOf, so what one takes for data the other does.

// span is one value in a line.
type span struct {
	start, end int
	class      class
	fixed      string // of a date or a time: its fake, which its writing decides
}

// window is the free part [from,to) of a line that a recogniser looks at. What
// is outside it is still read to tell where a value begins and ends.
type window struct {
	text     string
	from, to int
}

// recogniser finds one shape of data.
type recogniser struct {
	re *regexp.Regexp
	// need is a byte every match holds; it spares the lines without it.
	need string
	// whole skips all of a span judge refuses, not only its first digits.
	whole bool
	// judge gives the value in a match, whose submatch indexes m are those in
	// the line.
	judge func(w window, m []int) (span, bool)
}

const digits = "0123456789"

// recognisers run in this order; what one has taken is closed to the next.
var recognisers = []recogniser{
	{re: urlRE, need: ":", whole: true, judge: urlSpan},
	{re: emailInTextRE, need: "@", whole: true, judge: emailSpan},
	{re: dottedNameRE, need: ".", whole: true, judge: hostSpan},
	{re: uuidRE, need: "-", judge: uuidSpan},
	{re: ipv6InTextRE, need: ":", whole: true, judge: ipv6Span},
	{re: card.Starts, need: digits, judge: cardSpan}, // before its groups are read as dates or numbers
	{re: namedDateRE, need: digits, judge: namedDateSpan},
	{re: lateYearRE, need: ":", judge: lateYearSpan}, // before what it follows is taken
	{re: monthDayRE, need: ":", judge: namedDateSpan},
	{re: numericDateRE, need: digits, judge: numericDateSpan},
	{re: shortDateRE, need: "/", judge: shortDateSpan},
	{re: compactDateRE, need: digits, judge: compactDateSpan},
	{re: glogDateRE, need: ":", judge: glogDateSpan},
	{re: clockInTextRE, need: ":", judge: clockSpan},
	{re: ipv4InTextRE, need: ".", whole: true, judge: ipv4Span},
	{re: hexRE, need: digits, whole: true, judge: hexSpan},
	{re: mobileInTextRE, need: digits, judge: phoneSpan},
	{re: e164InTextRE, need: "+", judge: phoneSpan},
	{re: numberInTextRE, need: digits, whole: true, judge: numberSpan},
}

// escapeRE is a colour code of a terminal or an escape of one character, as a
// program writes them into a line: no part of the word that follows.
var escapeRE = regexp.MustCompile(`(?:\x1b|\\u001[bB]|\\x1[bB]|\\033)\[[0-9;]*[A-Za-z]` +
	`|\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[nrt])|%(?:2[0-9A-Fa-f]|3[A-Fa-f]|40|5[BbDd])`)

// productRE is a version of two parts in the User-Agent of a browser, which
// would read as a decimal, and the date Firefox sends as its version.
var productRE = regexp.MustCompile(`\b(?:(?:AppleWebKit|Safari|Firefox|Version)/\d{1,3}\.\d{1,3}\b|Gecko/20100101\b)`)

// readable is line with every escape and version of a browser blanked by bytes
// no value holds. Offsets stay.
func readable(line string) string {
	if strings.ContainsAny(line, "\x1b\\%") {
		line = escapeRE.ReplaceAllStringFunc(line, blank)
	}
	if strings.Contains(line, "/") {
		line = productRE.ReplaceAllStringFunc(line, blank)
	}
	return lookalike.MaskBrowserVersions(line)
}

func blank(s string) string { return strings.Repeat("\x01", len(s)) }

// spansOf returns the values in line, in their order.
func spansOf(line string) []span {
	if !strings.ContainsAny(line, digits+":@.") {
		return nil
	}
	text := readable(line)
	var found []span
	for _, r := range recognisers {
		if !strings.ContainsAny(text, r.need) {
			continue
		}
		var more []span
		from := 0
		for _, s := range found {
			more = r.find(window{text, from, s.start}, more)
			from = s.end
		}
		more = r.find(window{text, from, len(text)}, more)
		if len(more) > 0 {
			found = append(found, more...)
			slices.SortFunc(found, func(a, b span) int { return a.start - b.start })
		}
	}
	return found
}

// find adds the values r sees in w.
func (r recogniser) find(w window, found []span) []span {
	for pos := w.from; pos < w.to; {
		m := r.re.FindStringSubmatchIndex(w.text[pos:w.to])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += pos
			}
		}
		s, ok := r.judge(w, m)
		switch {
		case ok:
			found = append(found, s)
			pos = max(s.end, pos+1)
		case r.whole:
			pos = max(s.end, m[0]+1)
		default:
			pos = max(w.digitsEnd(m[0]), m[0]+1)
		}
	}
	return found
}

// digitsEnd is where the digits at i end.
func (w window) digitsEnd(i int) int {
	for i < w.to && isDigit(w.at(i)) {
		i++
	}
	return i
}

// at is the byte at i, or 0 outside the line.
func (w window) at(i int) byte {
	if i < 0 || i >= len(w.text) {
		return 0
	}
	return w.text[i]
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isAlnum(c byte) bool  { return isDigit(c) || isLetter(c) }

// alone reports that [s,e) is no part of a longer word.
func (w window) alone(s, e int) bool { return !isAlnum(w.at(s-1)) && !isAlnum(w.at(e)) }

// afterPoint reports that a point stands before i that joins it to a number or
// to a value taken before.
func (w window) afterPoint(i int) bool {
	return w.at(i-1) == '.' && (isDigit(w.at(i-2)) || i-1 == w.from && i > 1)
}

// pointFollows reports that the number goes on after e with a point.
func (w window) pointFollows(e int) bool { return w.at(e) == '.' && isDigit(w.at(e+1)) }

var (
	urlRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+]*:(?://|\\/\\/)`)
	// urlKeyRE is the next field of a line that separates fields by commas.
	urlKeyRE = regexp.MustCompile(`^,[A-Za-z_][\w.-]*[=:]`)
)

const (
	urlStops   = " \"'<>\\^`|"
	urlTrails  = ".,;:!?"
	urlOpens   = "([{"
	urlCloses  = ")]}"
	urlStarts  = "/.=&?#_-" // what a part of a URL in another script may follow
	asciiLimit = 0x80
)

// urlSpan takes a URL as far as it goes: to a character no URL holds, a closing
// bracket it did not open, or the punctuation of the sentence around it.
func urlSpan(w window, m []int) (span, bool) {
	var open []byte
	end := m[1]
scan:
	for end < w.to {
		c := w.at(end)
		switch {
		case c == '\\' && w.at(end+1) == '/':
			end++
		case c < ' ' || c == 0x7f || strings.IndexByte(urlStops, c) >= 0,
			c == ',' && urlKeyRE.MatchString(w.text[end:min(w.to, end+longestDate)]):
			break scan
		case strings.IndexByte(urlOpens, c) >= 0:
			open = append(open, urlCloses[strings.IndexByte(urlOpens, c)])
		case strings.IndexByte(urlCloses, c) >= 0:
			if len(open) == 0 || open[len(open)-1] != c {
				break scan
			}
			open = open[:len(open)-1]
		case c >= asciiLimit:
			n := len(otherWordRE.FindString(w.text[end:w.to]))
			if n == 0 || strings.IndexByte(urlStarts, w.at(end-1)) < 0 {
				break scan
			}
			end += n - 1
		}
		end++
	}
	end = m[1] + len(strings.TrimRight(w.text[m[1]:end], urlTrails))
	return span{start: m[0], end: end, class: link}, end > m[1]
}

// otherWordRE is a word of another script.
var otherWordRE = regexp.MustCompile(`^(?:[^\x00-\x7f\PL]|[^\x00-\x7f\PM]|[^\x00-\x7f\PN])+`)

var emailInTextRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})`)

func emailSpan(w window, m []int) (span, bool) {
	return span{start: m[0], end: m[1], class: email}, !lookalike.ScaledAsset(strings.ToLower(w.text[m[2]:m[3]]))
}

var (
	dottedNameRE = regexp.MustCompile(`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+`)
	portRE       = regexp.MustCompile(`^:\d{2,5}(?:\W|$)`)
	lettersRE    = regexp.MustCompile(`^[A-Za-z]{2,}$`)
)

// topDomains make a dotted name a domain without a port behind it. Those that
// are also the end of file names or of names in programs are left out.
var topDomains = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "io": true, "ai": true, "dev": true,
	"cloud": true, "tech": true, "xyz": true, "biz": true, "internal": true, "lan": true,
	"cn": true, "hk": true, "tw": true, "jp": true, "kr": true, "sg": true, "uk": true, "de": true, "fr": true,
	"ru": true, "au": true, "ca": true, "eu": true,
}

// hostSpan takes a dotted name that ends in a common top-level domain, or has a
// port and is no place in a source file.
func hostSpan(w window, m []int) (span, bool) {
	name := strings.TrimLeft(w.text[m[0]:m[1]], "-")
	start := m[1] - len(name)
	name = strings.TrimRight(name, "-")
	s := span{start: start, end: start + len(name), class: host}
	top := name[strings.LastIndexByte(name, '.')+1:]
	if topDomains[top] || topDomains[strings.ToLower(top)] && name == strings.ToUpper(name) {
		return s, true
	}
	return s, lettersRE.MatchString(top) && !strings.Contains(name, "_") && !lookalike.SourceFile(name) &&
		portRE.MatchString(w.text[s.end:min(len(w.text), s.end+7)])
}

// cardSpan takes a card number whole, as the card rule of the scanner reads it.
func cardSpan(w window, m []int) (span, bool) {
	end, _, ok := card.Read(w.text, m[0])
	return span{start: m[0], end: end, class: cardNumber}, ok && end <= w.to
}

var uuidRE = regexp.MustCompile(`[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}`)

func uuidSpan(w window, m []int) (span, bool) {
	return span{start: m[0], end: m[1], class: uuid}, w.alone(m[0], m[1])
}

var ipv6InTextRE = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)

// ipv6Span takes an address that holds a digit: "::" and "a::b" are more often
// names in a program.
func ipv6Span(w window, m []int) (span, bool) {
	start, end := m[0], m[1]
	if w.at(start) == ':' && w.at(start+1) != ':' {
		start++
	}
	for end > start && (w.at(end-1) == '.' || w.at(end-1) == ':' && w.at(end-2) != ':') {
		end--
	}
	text := w.text[start:end]
	addr, err := netip.ParseAddr(text)
	return span{start: start, end: end, class: ipv6},
		err == nil && addr.Is6() && strings.ContainsAny(text, digits) && w.alone(start, end)
}

var ipv4InTextRE = regexp.MustCompile(`\d+(?:\.\d+)+`)

// ipv4Span takes four numbers and no more: "v10.1.2.3" and "10.1.2.3rc1" are
// versions.
func ipv4Span(w window, m []int) (span, bool) {
	_, err := netip.ParseAddr(w.text[m[0]:m[1]])
	return span{start: m[0], end: m[1], class: ipv4}, err == nil && w.alone(m[0], m[1]) && !w.afterPoint(m[0])
}

var (
	hexRE = regexp.MustCompile(`(0[xX])?([0-9A-Fa-f]{8,})`)
	// unitRE is a number with a unit ("40960000B").
	unitRE = regexp.MustCompile(`^\d+[A-Fa-f]{1,2}$`)
)

// hexSpan takes a hexadecimal string with digits and letters. One of digits
// only is a number, unless it has 0x before it or is a fake one.
func hexSpan(w window, m []int) (span, bool) {
	s := span{start: m[4], end: m[5], class: hexadecimal}
	text := w.text[s.start:s.end]
	switch {
	case !w.alone(m[0], m[1]) || w.at(m[0]-1) == '.' && isDigit(w.at(m[0]-2)):
		return s, false
	case m[2] >= 0:
		return s, true
	case strings.Trim(text, digits) == "":
		return s, hexFakeRE.MatchString(text)
	}
	return s, strings.ContainsAny(text, digits) && !unitRE.MatchString(text)
}

var (
	mobileInTextRE = regexp.MustCompile(`(?:(?:\+|00)?86[ -]?)?1[3-9]\d(?:[ -]?\d{4}[ -]?\d{4}|\.\d{4}\.\d{4})`)
	e164InTextRE   = regexp.MustCompile(`\+[1-9](?:\d{7,14}|\d{0,3}(?:[ -]\d{1,12}){1,5})`)
)

// phoneSpan follows the phone rule of the scanner.
func phoneSpan(w window, m []int) (span, bool) {
	s := span{start: m[0], end: m[1], class: phone}
	if !w.alone(s.start, s.end) || w.at(s.start-1) == '.' || w.pointFollows(s.end) {
		return s, false
	}
	text := w.text[s.start:s.end]
	if text[0] != '+' {
		return s, true
	}
	count := len(digitRE.FindAllString(text, -1))
	least := 8
	if count != len(text)-1 { // in groups: shorter ones are arithmetic
		least = 10
	}
	return s, count >= least && count <= 15
}
