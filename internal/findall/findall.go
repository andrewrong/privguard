// Package findall finds the matches of a rule in a line, those included that
// an earlier match hides: a rule consumes the separator that ends its value,
// and the value after it needs that separator as its own boundary.
package findall

import "regexp"

// search is one search for hidden matches.
type search struct {
	from int
	// bounded: a match whose value starts at from does not count.
	bounded bool
}

// Submatches is re.FindAllStringSubmatchIndex(line, -1) followed by the hidden
// matches, so that no match of FindAll is lost.
//
// value is the span of the value of a match; an end of 0 means that the match
// has none. Where a value ends before its match does, the search goes on from
// the end of the value. A match whose value starts right there has no boundary
// in front of it and does not count: it would cut one long value in two.
//
// retry, when not nil, reports a match that is rejected in a way that may hide
// one starting inside it: the search goes on from its second byte.
func Submatches(re *regexp.Regexp, line string, value func(m []int) (s, e int), retry func(s, e int) bool) [][]int {
	out := re.FindAllStringSubmatchIndex(line, -1)
	found := len(out)
	var seen map[[2]int]bool // by the span of the value
	tried := map[search]bool{}
	for i := 0; i < len(out); i++ {
		s, e := value(out[i])
		if e <= s {
			continue
		}
		at := search{from: e, bounded: true}
		switch {
		case retry != nil && retry(s, e):
			at = search{from: out[i][0] + 1}
		case i < found && e >= out[i][1]:
			continue // nothing is consumed behind the value
		}
		for at.from < len(line) && !tried[at] {
			tried[at] = true
			m := next(re, line, at.from)
			if m == nil {
				break
			}
			start, end := value(m)
			if at.bounded && start == at.from {
				at.from = m[0] + 1
				continue
			}
			if seen == nil {
				seen = map[[2]int]bool{}
				for _, old := range out[:found] {
					s, e := value(old)
					seen[[2]int{s, e}] = true
				}
			}
			if span := [2]int{start, end}; !seen[span] {
				seen[span] = true
				out = append(out, m)
			}
			break
		}
	}
	return out
}

// next is the first match of re in line that starts at from or later.
func next(re *regexp.Regexp, line string, from int) []int {
	m := re.FindStringSubmatchIndex(line[from:])
	for i := range m {
		if m[i] >= 0 {
			m[i] += from
		}
	}
	return m
}
