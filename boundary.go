package privguard

import (
	"unicode"
	"unicode/utf8"
)

// minIdentifierWord is the number of letters and digits from which a Latin word
// is also looked for inside identifiers: shorter ones are parts of too many.
const minIdentifierWord = 4

// boundary reports whether the side of a match of a word is a place where a
// word may end. outer is the character next to the match, inner the one of the
// match beside it; before and after are the two sides of the seam in reading
// order, and next is what follows after.
type boundary func(outer, inner, before, after, next rune) bool

// kelvin is the Kelvin sign, which folds to "k".
const kelvin = '\u212a'

// asciiLetter includes the long s, which folds to "s".
func asciiLetter(r rune) bool {
	return r < utf8.RuneSelf && unicode.IsLetter(r) || r == 'ſ'
}

func asciiAlnum(r rune) bool { return asciiLetter(r) || r >= '0' && r <= '9' }

// wholeWord takes the Kelvin sign behind a word for the letter it folds to.
func wholeWord(outer, _, _, after, _ rune) bool {
	return !asciiAlnum(outer) && outer != '_' && !(outer == kelvin && after == kelvin)
}

func besideCJK(outer, _, _, _, _ rune) bool { return !asciiLetter(outer) }

func besideNumber(outer, _, _, _, _ rune) bool { return !asciiAlnum(outer) }

// inIdentifier also ends a word at "_", between a digit and what is none, and
// at the humps of camelCase: "aB", and "AB" of "ABc".
func inIdentifier(outer, inner, before, after, next rune) bool {
	switch {
	case !asciiAlnum(outer):
		return true
	case unicode.IsDigit(outer):
		return !unicode.IsDigit(inner)
	}
	return unicode.IsUpper(after) && (unicode.IsLower(before) || unicode.IsUpper(before) && unicode.IsLower(next))
}

// cjk reports a character of Chinese, Japanese or Korean writing.
func cjk(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul)
}

// boundaryOf is where word may begin and end, by what it is written with.
func boundaryOf(word string) boundary {
	var count int
	var letter, latin bool
	for _, r := range word {
		switch {
		case cjk(r):
			return besideCJK
		case unicode.IsLetter(r):
			letter, latin = true, latin || unicode.Is(unicode.Latin, r)
			count++
		case unicode.IsDigit(r):
			count++
		}
	}
	switch {
	case !letter && count > 0:
		return besideNumber
	case latin && count >= minIdentifierWord:
		return inIdentifier
	}
	return wholeWord
}

// stands reports whether line[s:e], a match of a word, is one by itself.
func (b boundary) stands(line string, s, e int) bool {
	first, size := utf8.DecodeRuneInString(line[s:e])
	last, _ := utf8.DecodeLastRuneInString(line[s:e])
	if s > 0 {
		prev, _ := utf8.DecodeLastRuneInString(line[:s])
		next, _ := utf8.DecodeRuneInString(line[s+size:])
		if !b(prev, first, prev, first, next) {
			return false
		}
	}
	if e < len(line) {
		follows, n := utf8.DecodeRuneInString(line[e:])
		next, _ := utf8.DecodeRuneInString(line[e+n:])
		return b(follows, last, last, follows, next)
	}
	return true
}
