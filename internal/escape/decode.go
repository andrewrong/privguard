package escape

import (
	"regexp"
	"strings"
)

// written matches the escapes and percent codes that stand for white space,
// "@", ":" or "/".
var written = regexp.MustCompile(`\\[nrt]|%(?:20|09|0[AaDd]|40|3[Aa]|2[Ff])`)

// standsFor is the character a match of written stands for.
func standsFor(code string) byte {
	switch strings.ToUpper(code) {
	case "%40":
		return '@'
	case "%3A":
		return ':'
	case "%2F":
		return '/'
	}
	return ' '
}

// Plain is text with every written code replaced by its character. No line is
// added or removed.
func Plain(text string) string {
	if !strings.ContainsAny(text, `\%`) {
		return text
	}
	return written.ReplaceAllStringFunc(text, func(code string) string { return string(standsFor(code)) })
}

// Reading is a line read with its written codes as the characters they stand
// for, together with where each byte of it comes from.
type Reading struct {
	Text string
	at   []int // the offset in the line of each byte of Text, and its length
	ends []int // by offset in the line: where the code that holds it ends
}

// Decode is the reading of line; ok is false when line holds no written code.
func Decode(line string) (r Reading, ok bool) {
	if !strings.ContainsAny(line, `\%`) {
		return Reading{}, false
	}
	codes := written.FindAllStringIndex(line, -1)
	if codes == nil {
		return Reading{}, false
	}
	r.ends = make([]int, len(line)+1)
	var text strings.Builder
	done := 0
	plain := func(end int) {
		for ; done < end; done++ {
			r.at = append(r.at, done)
			text.WriteByte(line[done])
		}
	}
	for _, c := range codes {
		plain(c[0])
		r.at = append(r.at, c[0])
		text.WriteByte(standsFor(line[c[0]:c[1]]))
		for i := c[0]; i < c[1]; i++ {
			r.ends[i] = c[1]
		}
		done = c[1]
	}
	plain(len(line))
	r.at = append(r.at, len(line))
	r.Text = text.String()
	return r, true
}

// Origin is the span of the line that the span [s,e) of Text was read from.
func (r Reading) Origin(s, e int) (int, int) { return r.at[s], r.at[e] }

// Code reports that the offset i of the line lies in a written code, and where
// that code ends.
func (r Reading) Code(i int) (end int, ok bool) { return r.ends[i], r.ends[i] > 0 }
