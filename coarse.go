package privguard

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Every word of the words list has an expression of its own, which reads all of
// a content: with many words that is slow. Before it runs, a cheap necessary
// condition is asked: the content holds the word, both folded as the
// expression ignores case. It only rules words out. It says nothing about where
// a word may end, which is left to the expression and boundaryOf.

// numberSeparators are what a numeric word ignores between its digits.
const numberSeparators = " ,-"

// unseparated takes numberSeparators out of a folded content.
var unseparated = func() *strings.Replacer {
	var pairs []string
	for _, c := range numberSeparators {
		pairs = append(pairs, string(c), "")
	}
	return strings.NewReplacer(pairs...)
}()

// foldCase maps every character to one of those it equals when case is ignored
// (unicode.SimpleFold, as in an expression with the flag i): the Kelvin sign
// and "k" to "K", the long s and "s" to "S".
func foldCase(s string) string {
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf { // the least of its orbit is the ASCII capital
			if 'a' <= r && r <= 'z' {
				return r - 'a' + 'A'
			}
			return r
		}
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
}

// candidates are the rules of sc that may match in text: all of them but the
// words of the words list that text cannot hold. text is folded once.
func (sc *Scanner) candidates(text string) []rule {
	var folded, joined string
	var haveFolded, haveJoined bool
	out := make([]rule, 0, len(sc.rules))
	for _, r := range sc.rules {
		if r.needle != "" {
			if !haveFolded {
				folded, haveFolded = foldCase(text), true
			}
			in := folded
			if r.numeric {
				if !haveJoined {
					joined, haveJoined = unseparated.Replace(folded), true
				}
				in = joined
			}
			if !strings.Contains(in, r.needle) {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}
