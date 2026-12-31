package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that stops reporting a word of the words list inside an identifier,
// or stops masking it there, differs from the exam.
//
// covers: A7
func TestExamCatchesTermInsideIdentifier(t *testing.T) {
	set := embedded(t)
	// The word as a case writes it, and with a capital.
	const word, title = "zq" + "alias", "Zq" + "alias"
	for name, shape := range map[string]string{
		"before an underscore": word + "_",
		"behind an underscore": "_" + word,
		"a camelCase hump":     "new" + title,
		"a PascalCase middle":  "Get" + title + "Name",
		"before a digit":       word + "2",
	} {
		// reported: a line with the shape is expected to be refused, and the
		// case says what Redact makes of it.
		reported := anyCase(set, opText, func(c Case) bool {
			return len(c.Redacted) == len(c.Lines) && slices.Contains(texts(c.Words), word) &&
				slices.ContainsFunc(c.Want, func(h Hit) bool {
					if h.Kind != "owner-literal" || h.Warn || h.Line == 0 {
						return false
					}
					line := string(c.Lines[h.Line-1])
					return strings.Contains(line, shape) && !strings.Contains(string(c.Redacted[h.Line-1]), shape)
				})
		})
		if !reported {
			t.Errorf("no case with a word %s", name)
		}
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}
