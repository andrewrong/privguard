// Package escape knows the escapes and terminal colour codes a program writes
// into a line: their last character is no part of the word that follows. The
// scanner and the faker of plain text read lines with it, and the scanner reads
// the codes that stand for a character as that character.
package escape

import (
	"regexp"
	"strings"
)

const (
	// colour is a colour code of a terminal up to its final letter, as the
	// escape byte or as it is written out.
	colour = `(?:\x1b|\\u001[bB]|\\x1[bB]|\\033)\[[0-9;]*`
	// char is a written escape of one character.
	char = `\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[nrt])`
)

var (
	// The number rules of the scanner take every percent escape, and of the
	// codes of a terminal only the colours.
	beforeNumber = regexp.MustCompile(colour + `m|` + char + `|%[0-9A-Fa-f]{2}`)
	// The faker takes every code of a terminal, and the percent escapes that
	// are punctuation in a URL.
	inText = regexp.MustCompile(colour + `[A-Za-z]|` + char + `|%(?:2[0-9A-Fa-f]|3[A-Fa-f]|40|5[BbDd])`)
)

// BeforeNumber is line with every escape blanked: the one of the two readings
// of the phone and card rules that is not the line itself. Offsets stay.
func BeforeNumber(line string) string { return blankAll(beforeNumber, line) }

// InText is line with every escape blanked, as the faker of plain text reads
// it. Offsets stay.
func InText(line string) string { return blankAll(inText, line) }

// Blank is as many bytes as s has, of a kind no value holds.
func Blank(s string) string { return strings.Repeat("\x01", len(s)) }

func blankAll(re *regexp.Regexp, line string) string {
	if !strings.ContainsAny(line, "\x1b\\%") {
		return line
	}
	return re.ReplaceAllStringFunc(line, Blank)
}
