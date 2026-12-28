package fake

import (
	"regexp"
	"strings"
	"time"
)

// Dates and times inside a text. Each is taken on its own, also when a time
// follows a date: both become fixed values, so nothing is lost by it.

const (
	weekdayForm = `(?:Mon|Tues?|Wed(?:nes)?|Thu(?:rs)?|Fri|Sat(?:ur)?|Sun)(?:day)?`
	monthForm   = `(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|` +
		`Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)`
)

var (
	namedDateRE = regexp.MustCompile(`(?i)(?:(` + weekdayForm + `)(,? ))?` +
		`(` + monthForm + ` \d{1,2},? \d{4}|\d{1,2}[ /-]` + monthForm + `[ /-]\d{4})`)
	// monthDayRE and shortDateRE are dates only before a time.
	monthDayRE  = regexp.MustCompile(`(?i)(?:(` + weekdayForm + `)(,? ))?(` + monthForm + ` {1,2}\d{1,2}) \d{1,2}:\d{2}`)
	shortDateRE = regexp.MustCompile(`(\d{2}/\d{2}/\d{2}) \d{1,2}:\d{2}`)
	// lateYearRE is the year after the time, as in "Jan  2 15:04:05 MST 2006".
	lateYearRE = regexp.MustCompile(`(?i)` + monthForm + ` {1,2}\d{1,2} \d{2}:\d{2}:\d{2}(?: [A-Z]{3,4}| [+-]\d{4})? ((?:19|20)\d{2})`)

	numericDateRE = regexp.MustCompile(`\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}` +
		`|\d{4}年\d{1,2}月(?:\d{1,2}日)?|\d{1,2}月\d{1,2}日|((?:19|20)\d{2}[-/]\d{2})`)
	compactDateRE = regexp.MustCompile(`((?:19|20)\d{6})(?:([T _-]?)(\d{6})Z?)?`)
	// glogDateRE is month and day behind the level of a line of glog.
	glogDateRE = regexp.MustCompile(`[DIWEF](\d{4}) \d{2}:\d{2}:\d{2}\.\d`)
)

// textLayouts are the writings of a date in a text. Of those that can read a
// value the one that writes it the same way counts.
var textLayouts = []string{
	"2006-01-02", "2006-1-2", "2006/01/02", "2006/1/2", "2006.01.02", "2006.1.2", "2006-01", "2006/01",
	"2006年01月02日", "2006年1月2日", "2006年01月", "2006年1月", "01月02日", "1月2日",
	"02.01.2006", "2.1.2006", "01/02/2006", "1/2/2006", "02/01/2006", "2/1/2006",
	"01-02-2006", "1-2-2006", "02-01-2006", "2-1-2006",
	"Jan 02, 2006", "Jan 2, 2006", "January 02, 2006", "January 2, 2006", "Jan 02 2006", "Jan 2 2006",
	"January 02 2006", "January 2 2006", "02 Jan 2006", "2 Jan 2006", "02 January 2006", "2 January 2006",
	"02-Jan-2006", "2-Jan-2006", "02/Jan/2006", "2/Jan/2006",
	"Jan _2", "Jan 02", "Jan 2", "January _2", "January 02", "January 2",
	"06/01/02", "01/02/06", "02/01/06",
}

// fixedText is the fixed date in the writing of value, if value is a date.
func fixedText(value string) (string, bool) {
	lenient := ""
	for _, layout := range textLayouts {
		t, err := time.Parse(layout, value)
		if err != nil {
			continue
		}
		if strings.EqualFold(t.Format(layout), value) {
			return sameCase(newYear.Format(layout), value), true
		}
		if lenient == "" {
			lenient = sameCase(newYear.Format(layout), value)
		}
	}
	return lenient, lenient != ""
}

// sameCase writes the names in fixed as value does.
func sameCase(fixed, value string) string {
	switch value {
	case strings.ToUpper(value):
		return strings.ToUpper(fixed)
	case strings.ToLower(value):
		return strings.ToLower(fixed)
	}
	return fixed
}

// dateSpan is the date at [s,e), if there is one.
func (w window) dateSpan(s, e int) (span, bool) {
	fixed, ok := fixedText(w.text[s:e])
	return span{start: s, end: e, class: date, fixed: fixed}, ok
}

// namedDateSpan takes a date with the name of its month, and the day of the
// week before it.
func namedDateSpan(w window, m []int) (span, bool) {
	s, ok := w.dateSpan(m[6], m[7])
	if !ok || !w.alone(m[0], m[7]) {
		return s, false
	}
	if m[2] >= 0 {
		day := "Sat" // 2000-01-01 was one
		if strings.HasSuffix(strings.ToLower(w.text[m[2]:m[3]]), "day") {
			day = "Saturday"
		}
		s.start, s.fixed = m[2], sameCase(day, w.text[m[2]:m[3]])+w.text[m[4]:m[5]]+s.fixed
	}
	return s, true
}

func lateYearSpan(w window, m []int) (span, bool) {
	return span{start: m[2], end: m[3], class: date, fixed: "2000"}, w.alone(m[2], m[3])
}

func numericDateSpan(w window, m []int) (span, bool) {
	s, ok := w.dateSpan(m[0], m[1])
	next := w.at(s.end)
	monthOnly := m[2] >= 0
	return s, ok && !isDigit(w.at(s.start-1)) && !w.afterPoint(s.start) && !isDigit(next) && !w.pointFollows(s.end) &&
		!(monthOnly && (next == '-' || next == '/') && isDigit(w.at(s.end+1)))
}

func shortDateSpan(w window, m []int) (span, bool) {
	s, ok := w.dateSpan(m[2], m[3])
	return s, ok && w.alone(s.start, s.end) && w.at(s.start-1) != '/'
}

// compactDateSpan takes a date of digits only, with the time of digits only
// that may follow it.
func compactDateSpan(w window, m []int) (span, bool) {
	s := span{start: m[0], end: m[3], class: date, fixed: "20000101"}
	if _, ok := inLayout(w.text[m[2]:m[3]], []string{"20060102"}); !ok || isAlnum(w.at(s.start-1)) || w.afterPoint(s.start) {
		return s, false
	}
	if m[6] >= 0 && !isAlnum(w.at(m[1])) && !w.pointFollows(m[7]) {
		if _, ok := inLayout(w.text[m[6]:m[7]], []string{"150405"}); ok {
			s.end, s.fixed = m[1], s.fixed+w.text[m[4]:m[5]]+"000000"+w.text[m[7]:m[1]]
			return s, true
		}
	}
	return s, !isAlnum(w.at(s.end)) && !w.pointFollows(s.end)
}

func glogDateSpan(w window, m []int) (span, bool) {
	_, ok := inLayout(w.text[m[2]:m[3]], []string{"0102"})
	return span{start: m[2], end: m[3], class: date, fixed: "0101"}, ok && !isAlnum(w.at(m[0]-1))
}

var (
	clockInTextRE = regexp.MustCompile(`(\d{1,2}):[0-5]\d(:[0-5]\d)?`)
	halfRE        = regexp.MustCompile(`^ ?[AaPp][Mm]`)
	utcRE         = regexp.MustCompile(`^ ?(?:Z|z|UTC|GMT)`)
	offsetRE      = regexp.MustCompile(`^ ?[+-](?:0\d|1[0-4]):?[0-5]\d`)
	shortOffsetRE = regexp.MustCompile(`^[+-](?:0\d|1[0-4])`)
	pointRE       = regexp.MustCompile(`^\.\d+`)
	millisRE      = regexp.MustCompile(`^,\d{3}`)
	hexPairRE     = regexp.MustCompile(`^:[0-9A-Fa-f]{2}(?:[^0-9A-Za-z]|$)`)
	pairRE        = regexp.MustCompile(`^[0-9A-Fa-f]{1,2}$`)
)

// clockSpan takes a time of day with its fraction, am or pm, and zone.
func clockSpan(w window, m []int) (span, bool) {
	s := span{start: m[0], end: m[1], class: date}
	if _, ok := inLayout(w.text[m[2]:m[3]], []string{"15"}); !ok || !w.clockStarts(s.start) ||
		isDigit(w.at(s.end)) || hexPairRE.MatchString(w.text[s.end:min(len(w.text), s.end+4)]) {
		return s, false
	}
	seconds := m[4] >= 0
	take := func(re *regexp.Regexp) string {
		part := re.FindString(w.text[s.end:w.to])
		s.end += len(part)
		return part
	}
	fraction := take(pointRE)
	if comma := millisRE.FindString(w.text[s.end:w.to]); seconds && fraction == "" && comma != "" {
		if next := w.at(s.end + len(comma)); !isDigit(next) && next != '.' {
			fraction = take(millisRE)
		}
	}
	half := w.word(&s, halfRE)
	// Without seconds "08:30-09:30" is a span of time, except behind a date.
	zone := w.word(&s, utcRE)
	if zone == "" && (seconds || w.from > 0 && s.start-1 <= w.from) {
		if zone = w.word(&s, offsetRE); zone == "" {
			zone = w.word(&s, shortOffsetRE)
		}
	}
	clock := digitRE.ReplaceAllString(w.text[m[0]:m[1]], "0")
	if half != "" { // midnight is 12 am
		clock = "12" + clock[strings.IndexByte(clock, ':'):]
		half = strings.NewReplacer("p", "a", "P", "A").Replace(half)
	}
	zone = strings.Replace(digitRE.ReplaceAllString(zone, "0"), "-", "+", 1)
	s.fixed = clock + digitRE.ReplaceAllString(fraction, "0") + half + zone
	return s, true
}

// word moves the end of s over what re matches there, if no letter or digit
// follows it.
func (w window) word(s *span, re *regexp.Regexp) string {
	part := re.FindString(w.text[s.end:w.to])
	next := s.end + len(part)
	if part == "" || isAlnum(w.at(next)) || w.at(next) == ':' && isDigit(w.at(next+1)) {
		return ""
	}
	s.end = next
	return part
}

// clockStarts reports that a time may begin at i. "main.go:12:34" is a line and
// a column, and "00:11:22:33" no time.
func (w window) clockStarts(i int) bool {
	prev := w.at(i - 1)
	switch {
	case prev == 'T' || prev == 't':
		return !isLetter(w.at(i - 2))
	case isAlnum(prev) || w.afterPoint(i):
		return false
	case prev != ':' || i-1 == w.from:
		return true
	}
	start := i - 1
	for start > w.from && (isAlnum(w.at(start-1)) || strings.IndexByte("._-", w.at(start-1)) >= 0) {
		start--
	}
	before := w.text[start : i-1]
	return w.at(i-2) != ':' && !strings.Contains(before, ".") && !pairRE.MatchString(before)
}
