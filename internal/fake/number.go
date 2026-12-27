package fake

import (
	"iter"
	"regexp"
	"strconv"
	"strings"
)

// numberRE is a whole string that is a number, thousands separators allowed.
var numberRE = regexp.MustCompile(`^[+-]?(?:(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$`)

// number is a numeric value however it was written: digits * 10^exp, digits
// having no zero at either end. Zero is the zero value.
type number struct {
	negative bool
	digits   string
	exp      int64
}

// parseNumber reads text that numberRE or the JSON grammar accepts.
func parseNumber(text string) number {
	mantissa, exponent := strings.ReplaceAll(text, ",", ""), ""
	if i := strings.IndexAny(mantissa, "eE"); i >= 0 {
		mantissa, exponent = mantissa[:i], mantissa[i+1:]
	}
	negative := strings.HasPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(strings.TrimLeft(mantissa, "+-"), ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	short := strings.TrimRight(digits, "0")
	if short == "" {
		return number{}
	}
	// An exponent out of range saturates: the number is absurd either way.
	exp, _ := strconv.ParseInt(exponent, 10, 32)
	return number{negative: negative, digits: short, exp: exp - int64(len(fraction)) + int64(len(digits)-len(short))}
}

// maxJoined is how many digits groups are joined to; a single run may be longer.
const maxJoined = 32

var (
	digitsRE = regexp.MustCompile(`\d+`)
	// groupRE is what may stand between the digit groups of one number.
	groupRE = regexp.MustCompile("^[ ,'_\u00a0\u202f\uff0c-]$")
)

// numbersIn yields every number text can be read to hold. Which separators
// join groups and which stand between two numbers is not known, so each way
// to join neighbouring groups counts.
func numbersIn(text string) iter.Seq[number] {
	runs := digitsRE.FindAllStringIndex(text, -1)
	gap := func(i int) string { // what follows run i, up to the next one
		if i+1 >= len(runs) {
			return ""
		}
		return text[runs[i][1]:runs[i+1][0]]
	}
	return func(yield func(number) bool) {
		for i := range runs {
			if i > 0 && gap(i-1) == "." {
				continue // a fraction starts no number
			}
			joined := ""
			for k := i; k < len(runs); k++ {
				joined += text[runs[k][0]:runs[k][1]]
				value := joined
				if gap(k) == "." {
					value += "." + text[runs[k+1][0]:runs[k+1][1]]
				}
				if !yield(parseNumber(value)) {
					return
				}
				if len(joined) >= maxJoined || !groupRE.MatchString(gap(k)) {
					break
				}
			}
		}
	}
}
