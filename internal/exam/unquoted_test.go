package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that again passes an unquoted password of a configuration file, or
// leaves the body of a private key in what Redact returns, differs from the
// exam.
//
// covers: A7
func TestExamCatchesUnquotedPasswordAndKeyBody(t *testing.T) {
	set := embedded(t)
	for _, ext := range []string{".yaml", ".env.example", ".ini"} {
		if !anyCase(set, opText, func(c Case) bool {
			return slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == "password-literal" && !h.Warn && strings.HasSuffix(h.File, ext) &&
					!strings.Contains(string(c.Lines[h.Line-1]), `"`)
			})
		}) {
			t.Errorf("no case with an unquoted password in a %s file", ext)
		}
	}
	// A row of a key body, as the cases write one.
	row := strings.Repeat("Zq9x", 16)
	const begin, end, marker = "-----BEG" + "IN ", "-----E" + "ND ", "[redacted:private-key]"
	// masked: a case gives the lines with a row and says that Redact hides it.
	masked := func(name string, is func(input, redacted string) bool) {
		t.Helper()
		if !anyCase(set, opText, func(c Case) bool {
			input, redacted := c.input(), strings.Join(texts(c.Redacted), "\n")
			return strings.Contains(input, row) && strings.Contains(redacted, marker) &&
				!strings.Contains(redacted, row) && is(input, redacted)
		}) {
			t.Errorf("no case with %s", name)
		}
	}
	masked("a key over several lines", func(in, _ string) bool {
		return strings.Contains(in, "\n"+row+"\n"+end)
	})
	masked("a key in one line", func(in, _ string) bool {
		return strings.Contains(in, `\n`+row+`\n`+end)
	})
	masked("a key without an end that ordinary text follows", func(in, out string) bool {
		return strings.Contains(in, begin) && !strings.Contains(in, end) && strings.HasSuffix(out, "\nupload done")
	})
	masked("the body and end of a cut key", func(in, _ string) bool {
		return !strings.Contains(in, begin) && strings.Contains(in, end)
	})
	noProblems(t)
}
