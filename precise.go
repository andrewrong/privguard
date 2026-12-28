package privguard

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/andrewrong/privguard/internal/fieldname"
)

// An amount, share count or cost in test data with many significant digits was
// likely copied from real data. It is only reminded of: never a Finding, never
// a refusal.

// maxDigits is how many significant digits a made-up value needs at most.
const maxDigits = 3

// computedMarker on a line says its values are computed from made-up ones. It
// silences this reminder only: no rule reads it.
const computedMarker = "privguard:computed"

// assignRE is a field name, ":", "=" or ":=" and a number literal, which may
// be quoted and carry a sign, a currency symbol and thousands separators.
// Group 1 is the name, group 2 the number.
var assignRE = regexp.MustCompile(`([\p{L}\p{N}_-]+)\\?["'\x60]?[ \t]*(?::=|[:=])[ \t]*\\?["'\x60]?` +
	`[+-]?(?:[$¥￥€£][ \t]?)?[+-]?((?:\d{1,3}(?:,\d{3})+|\d+(?:_\d+)*)(?:\.\d+)?|\.\d+)`)

// testDirs are the directory names that hold test data.
var testDirs = []string{"test", "tests", "testdata", "fixtures", "__tests__"}

// testNames are the file names that hold test data.
var testNames = []string{"*_test.*", "test_*.*", "*.test.*", "*.spec.*"}

// amountWords are the words of a field name that make it an amount; the
// Chinese ones have no word boundaries and count anywhere in the name.
var (
	amountWords   = []string{"amount", "amt", "cost", "shares", "qty", "quantity", "balance"}
	amountChinese = []string{"金额", "股数", "数量", "成本", "余额"}
)

func testPath(name string) bool {
	parts := strings.Split(name, "/")
	dirs, base := parts[:len(parts)-1], parts[len(parts)-1]
	return slices.ContainsFunc(dirs, func(d string) bool { return slices.Contains(testDirs, d) }) ||
		slices.ContainsFunc(testNames, func(p string) bool {
			ok, _ := path.Match(p, base) // the patterns are well formed
			return ok
		})
}

func amountField(name string) bool {
	return slices.ContainsFunc(amountChinese, func(w string) bool { return strings.Contains(name, w) }) ||
		slices.ContainsFunc(words(name), func(w string) bool { return slices.Contains(amountWords, strings.ToLower(w)) })
}

// words splits a field name at underscores, hyphens and changes of case:
// "USDAmount_net" is "USD", "Amount", "net".
func words(name string) []string {
	var out []string
	runes := []rune(name)
	start := 0
	cut := func(end int) {
		if end > start {
			out = append(out, string(runes[start:end]))
		}
		start = end
	}
	for i, r := range runes {
		switch {
		case r == '_' || r == '-':
			cut(i)
			start = i + 1
		case i > 0 && unicode.IsUpper(r) && (unicode.IsLower(runes[i-1]) ||
			unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])):
			cut(i)
		}
	}
	cut(len(runes))
	return out
}

// significant is the number of digits of a number literal without separators,
// the point and the zeros at both ends.
func significant(number string) int {
	digits := strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return r
		}
		return -1
	}, number)
	return len(strings.Trim(digits, "0"))
}

func preciseAmount(line string) bool {
	for _, m := range assignRE.FindAllStringSubmatch(line, -1) {
		// An ID is no amount, whatever else its name says.
		if amountField(m[1]) && !fieldname.IsID(m[1]) && significant(m[2]) > maxDigits {
			return true
		}
	}
	return false
}

// preciseAt is the "file:line" of a line to remind of, or "".
func (sc *Scanner) preciseAt(file string, line int, text string) string {
	if !testPath(file) || strings.Contains(text, computedMarker) || !preciseAmount(text) {
		return ""
	}
	return fmt.Sprintf("%s:%d", sc.Redact(file), line)
}

// PreciseAmountReminder is the reminder for the files of ref in the git
// directory dir (the history is not read): the "file:line" places in test data
// that hold an amount with many significant digits, never a value; "" when
// there is none. terms are masked in file names.
func PreciseAmountReminder(ctx context.Context, dir, ref string, terms []string) (string, error) {
	return preciseReminder(ctx, dir, ref, Config{Literals: terms})
}

// PreciseAmounts is PreciseAmountReminder for the files at HEAD of dir; it
// also masks the values Vault finds in file names.
func (c PublicationCheck) PreciseAmounts(ctx context.Context, dir string) (string, error) {
	return preciseReminder(ctx, dir, "HEAD", Config{Literals: c.Terms, Vault: c.Vault})
}

// preciseReminder masks in file names what a scanner of names finds.
func preciseReminder(ctx context.Context, dir, ref string, names Config) (string, error) {
	sc, err := New(names)
	if err != nil {
		return "", err
	}
	blobs, err := listBlobs(ctx, dir, ref)
	if err != nil {
		return "", err
	}
	blobs = slices.DeleteFunc(blobs, func(b blobRef) bool { return !testPath(b.name) })
	var at []string
	err = readBlobs(ctx, dir, blobs, func(b blobRef, content []byte, tooBig bool) {
		if tooBig || skipsText(strings.ToLower(path.Ext(b.name)), content, checkFileKnown(b.name, content, nil)) {
			return
		}
		for i, text := range strings.Split(string(content), "\n") {
			if p := sc.preciseAt(b.name, i+1, text); p != "" {
				at = append(at, p)
			}
		}
	})
	if err != nil || len(at) == 0 {
		return "", err
	}
	return preciseText(at), nil
}

// maxPlaces is how many places a reminder lists.
const maxPlaces = 20

// reminderText is head and the places at: each once, at most maxPlaces.
func reminderText(head string, at []string) string {
	seen := map[string]bool{}
	at = slices.DeleteFunc(slices.Clone(at), func(p string) bool {
		old := seen[p]
		seen[p] = true
		return old
	})
	lines := append([]string{head}, at[:min(len(at), maxPlaces)]...)
	if more := len(at) - maxPlaces; more > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(lines, "\n")
}

// preciseText is the reminder of the places at.
func preciseText(at []string) string {
	return reminderText("privguard reminder (not blocking): test data with more than 3 significant digits may be copied from real data", at) +
		"\nTest data standard: docs/test-data.md"
}
