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

// A program that passes more than the whole forms of a reference, a
// placeholder or a name, or more than a method name as a Vault token, differs
// from the exam.
//
// covers: A6
func TestExamCatchesWiderPasswordExceptions(t *testing.T) {
	set := embedded(t)
	// refused: a text case expects a hit of kind on a line of a file that is as
	// is says.
	refused := func(kind string, is func(file, line string) bool) bool {
		return anyCase(set, opText, func(c Case) bool {
			return !c.Private && slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == kind && !h.Warn && h.Line > 0 && is(c.File, string(c.Lines[h.Line-1]))
			})
		})
	}
	// A line that holds all the parts, in a file whose name holds in.
	password := func(in string, parts ...string) {
		t.Helper()
		if !refused("password-literal", func(file, line string) bool {
			return file != "" && strings.Contains(file, in) &&
				!slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(line, p) })
		}) {
			t.Errorf("no refused password with %q in a file with %q", parts, in)
		}
	}
	for _, part := range []string{
		"ENC[", "ENC(", "os.environ/", "process.env.", "secrets.", "ENV[", "env(", "$__file{", "vault:", "arn:",
		"[[", "((", "@@", "__", "REPLACE_ME",
		"PasswordInput", "my-app-tls",
	} {
		password(".yaml", part)
	}
	password("locales/", "Wachtwoord1")
	password("config/", "Wachtwoord")
	password(".ini", "secret", "-2024")
	// A token of two numbers before punctuation, and one of one number in
	// quotes.
	token := "s" + "."
	for name, is := range map[string]func(string) bool{
		"two numbers before a bracket": func(l string) bool { return strings.HasSuffix(l, ")") },
		"two numbers before a comma":   func(l string) bool { return strings.HasSuffix(l, ",") },
		"one number in quotes":         func(l string) bool { return strings.HasSuffix(l, `"`) },
	} {
		if !refused("vault-service-token", func(_, line string) bool { return strings.Contains(line, token) && is(line) }) {
			t.Errorf("no case with a Vault token of %s", name)
		}
	}
	noProblems(t)
}
