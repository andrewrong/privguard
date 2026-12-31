package review

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// badOrigins are addresses of bytes that no name of an account or a repository
// is made of.
func badOrigins() map[string]string {
	const base = "https://example.com/zqacct/zqtool"
	scp := "git" + "@" + "example.com:zqacct/zqtool"
	return map[string]string{
		"an escaped bad byte":      base + "%FF",
		"a bad byte as it is":      scp + "\xff",
		"a bad byte in the host":   "https://example.com%FF/zqacct/zqtool",
		"a half of a rune":         "https://example.com/zq%C3/zqtool",
		"a surrogate":              "https://example.com/zqacct/%ED%A0%80",
		"a null":                   base + "%00",
		"a delete":                 scp + "\x7f",
		"a control of two bytes":   base + "%C2%85",
		"a line break in the host": "git" + "@" + "exa\nmple.com:zqacct/zqtool",
	}
}

// hidden is what the address raw names leaves of a line that holds it as it is.
func hidden(raw string) (line, got string) {
	line = "example.com/zqacct/zqtool and " + raw
	return line, parseAddress(raw).hide(line)
}

// covers: A2
func TestOwnAddressNeverPanics(t *testing.T) {
	t.Parallel()
	for name, raw := range badOrigins() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if line, got := hidden(raw); got != line {
				t.Error("something was replaced")
			}
		})
	}
}

// covers: A2
func FuzzOwnAddress(f *testing.F) {
	f.Add("https://example.com/zqacct/zqtool.git")
	for _, raw := range badOrigins() {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		line, got := hidden(raw)
		plain := utf8.ValidString(raw) && !strings.ContainsFunc(raw, unicode.IsControl)
		// In a URL the bad bytes may stand in what is no part of the address;
		// after "git@" everything is a part of it.
		if !plain && strings.HasPrefix(raw, "git"+"@") && got != line {
			t.Errorf("replaced for %q", raw)
		}
	})
}
