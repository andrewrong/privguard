package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that again misses a token before punctuation, a value behind a
// written escape, one of the further key headers, a URL password without a user
// or one of the forms of a curl password differs from the exam.
//
// covers: A8
func TestExamCatchesPunctuationAndEscapes(t *testing.T) {
	set := embedded(t)
	// asked: a public text case expects a hit of kind on a line that is as is
	// says.
	asked := func(kind string, is func(line string) bool) bool {
		return anyCase(set, opText, func(c Case) bool {
			return !c.Private && slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == kind && !h.Warn && h.Line > 0 && is(string(c.Lines[h.Line-1]))
			})
		})
	}
	has := func(part string) func(string) bool {
		return func(line string) bool { return strings.Contains(line, part) }
	}
	ends := func(end string) func(string) bool {
		return func(line string) bool { return strings.HasSuffix(line, end) }
	}
	token := "np" + "m_"
	for _, after := range []string{"&", ")", ",", "."} {
		if !asked("npm-access-token", func(l string) bool { return strings.Contains(l, token) && strings.HasSuffix(l, after) }) {
			t.Errorf("no case with a token before %q", after)
		}
	}
	for _, code := range []string{`\n`, `\t`, "%20", "%0A", "%2F"} {
		if !asked("ipv4", has(code+"10"+".")) {
			t.Errorf("no case with a private address behind %s", code)
		}
	}
	for kind, part := range map[string]string{
		"owner-literal":    `\nzq`,
		"real-data":        "%20" + "86421",
		"email":            "%40",
		"aws-access-token": `\n` + "AK" + "IA",
		"url-credentials":  "://:",
	} {
		if !asked(kind, has(part)) {
			t.Errorf("%s: no case with %q", kind, part)
		}
	}
	for _, header := range []string{"PGP PRIV", "SSH2 ENCRYPTED PRIV"} {
		if !asked("private-key", has(header)) {
			t.Errorf("no case with a %sATE KEY header", header)
		}
	}
	curl := "cu" + "rl "
	for name, is := range map[string]func(string) bool{
		"special characters":         has("!%^*+=?~:/[]"),
		"a shell in quotes":          has(`sh -c '` + curl),
		"a JSON string":              has(`{"cmd": "` + curl),
		"backticks":                  has("`" + curl),
		"flags together":             has(curl + "-su "),
		"a comma behind":             ends(","),
		"a hash behind":              ends("#"),
		"a redirection behind":       ends(">"),
		"a continued line's -u flag": func(l string) bool { return strings.HasPrefix(l, "  -u ") },
	} {
		if !asked("curl-auth-user", is) {
			t.Errorf("no curl case with %s", name)
		}
	}
	if !asked("owner-literal", has("868686 86x")) {
		t.Error("no case with a number word of repeated 86")
	}
	if !anyCase(set, opText, func(c Case) bool {
		return len(c.Want) == 0 && slices.ContainsFunc(texts(c.Lines), has("zq\u212a"))
	}) {
		t.Error("no case with a short word before the Kelvin sign")
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}
