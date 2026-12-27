package vault

import (
	"iter"
	"regexp"
	"strings"
	"unicode/utf8"
)

// maxRuns is how many runs of letters and digits are joined to one value.
const maxRuns = 12

// runRE is letters and digits written together. A run is never cut: digits
// inside a longer one, such as a hash, are no value of their own.
var runRE = regexp.MustCompile(`[0-9A-Za-z]+`)

// joiners are the characters of which one may stand between two runs of a value.
const joiners = ",.'’_- \u00a0\u202f"

// candidates yields the normalized form of every value line can be read to
// hold, and its span [start,end) in line. Whether a separator joins two groups of one value or stands between two
// values is not known, so every sequence of neighbouring runs counts: the
// whole, each segment and what is between.
func candidates(line string) iter.Seq2[string, [2]int] {
	runs := runRE.FindAllStringIndex(line, -1)
	gap := func(i int) string { return line[runs[i][1]:runs[i+1][0]] }
	// inNumber: the point after run i is a decimal one, no place to cut.
	inNumber := func(i int) bool {
		return i+1 < len(runs) && gap(i) == "." && allDigits(line[runs[i][0]:runs[i][1]]) &&
			countDigits(line[runs[i+1][0]:runs[i+1][0]+1]) == 1
	}
	return func(yield func(string, [2]int) bool) {
		for i := range runs {
			if i > 0 && inNumber(i-1) {
				continue
			}
			start := runs[i][0]
			before := line[:start]
			if strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "..") && (i == 0 || gap(i-1) != ".") {
				start-- // ".5"
			}
			digits := 0
			for k := i; k < min(len(runs), i+maxRuns); k++ {
				if k > i && !joins(gap(k-1)) {
					break
				}
				digits += countDigits(line[runs[k][0]:runs[k][1]])
				if digits < minDigits || inNumber(k) {
					continue
				}
				if text, ok := normalize(line[start:runs[k][1]]); ok && !yield(text, [2]int{start, runs[k][1]}) {
					return
				}
			}
		}
	}
}

func joins(gap string) bool {
	return utf8.RuneCountInString(gap) == 1 && strings.Contains(joiners, gap)
}

func allDigits(text string) bool { return countDigits(text) == len(text) }
