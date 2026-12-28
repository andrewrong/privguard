package fake

import (
	"regexp"
	"strings"
	"time"
)

// Every date becomes 2000-01-01 and every time 00:00:00, in the writing of the
// real one. A time zone offset is part of the value, so it becomes +00:00.

// dateLayouts are the writings of a date that are known, the padded one of two
// first: "1" also accepts "01".
var dateLayouts = []string{
	"2006-01-02", "2006-1-2", "2006/01/02", "2006/1/2", "2006.01.02", "2006.1.2",
	"2006-01", "2006/01", "2006年01月02日", "2006年1月2日", "2006年01月", "2006年1月",
	"02.01.2006", "2.1.2006", "01/02/2006", "1/2/2006", "02/01/2006", "2/1/2006", "01-02-2006", "02-01-2006",
	"Jan 2, 2006", "January 2, 2006", "02 Jan 2006", "2 Jan 2006", "2 January 2006", "02-Jan-2006",
	"Mon, 02 Jan 2006", "Mon, 2 Jan 2006",
}

// digitLayouts are dates written as digits only; one may as well be a number.
var digitLayouts = []string{"20060102", "20060102150405"}

// mixedLayouts are compact dates that hold a letter or a space.
var mixedLayouts = []string{"20060102T150405", "20060102T150405Z", "20060102 150405"}

// longestDate bounds what is tried as a date.
const longestDate = 64

var newYear = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// clockRE is an optional date with its separator, a time of day with optional
// seconds and fraction, an optional am or pm, and an optional zone.
var clockRE = regexp.MustCompile(`^(?:(.+)([Tt ]))?(\d{1,2}:\d{2}(?::\d{2})?)([.,]\d{1,9})?( ?[AaPp][Mm])?( ?(?:Z|z|UTC|GMT|[+-]\d{2}(?::?\d{2})?))?$`)

var digitRE = regexp.MustCompile(`\d`)

// fixedDate is the fixed date in the writing of value, if value is a date, a
// time or both.
func fixedDate(value string) (string, bool) {
	if len(value) > longestDate {
		return "", false
	}
	if fixed, ok := inLayout(value, dateLayouts); ok {
		return fixed, true
	}
	if fixed, ok := inLayout(value, mixedLayouts); ok {
		return fixed, true
	}
	m := clockRE.FindStringSubmatch(value)
	if m == nil {
		return "", false
	}
	date, separator, clock, fraction, half, zone := m[1], m[2], m[3], m[4], m[5], m[6]
	if _, ok := inLayout(clock, []string{"15:04:05", "15:04"}); !ok {
		return "", false
	}
	if date != "" {
		fixed, ok := inLayout(date, dateLayouts)
		if !ok {
			return "", false
		}
		date = fixed
	}
	clock = digitRE.ReplaceAllString(clock, "0")
	if half != "" { // midnight is 12 am
		clock = "12" + clock[strings.IndexByte(clock, ':'):]
		half = strings.NewReplacer("p", "a", "P", "A").Replace(half)
	}
	zone = strings.Replace(digitRE.ReplaceAllString(zone, "0"), "-", "+", 1)
	return date + separator + clock + digitRE.ReplaceAllString(fraction, "0") + half + zone, true
}

// fixedDigits is fixedDate for a date of digits only.
func fixedDigits(value string) (string, bool) { return inLayout(value, digitLayouts) }

// anyFixedDate is the fake of a value of class date.
func anyFixedDate(value string) string {
	if fixed, ok := fixedDigits(value); ok {
		return fixed
	}
	fixed, _ := fixedDate(value)
	return fixed
}

func inLayout(value string, layouts []string) (string, bool) {
	for _, layout := range layouts {
		if _, err := time.Parse(layout, value); err == nil {
			return newYear.Format(layout), true
		}
	}
	return "", false
}
