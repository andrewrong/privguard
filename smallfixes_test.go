package privguard

import (
	"testing"
	"unicode/utf8"
)

// term is the scanner of one word of the list.
func term(t *testing.T, word string) *Scanner {
	t.Helper()
	sc, err := New(Config{Literals: []string{word}})
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// A word of repeated "86" also reads as a country code and a number. Where that
// reading is refused for what follows it, the word itself still stands.
//
// covers: A6
func TestNumberTermRepeatedPrefix(t *testing.T) {
	t.Parallel()
	word := j("8686", "86")
	sc := term(t, word)
	for _, rest := range []string{" 86x", " 8686", "-86z", ", 86a"} {
		line := "no " + word + rest
		if got := sc.ScanText("t", line); len(got) != 1 || got[0].Kind != KindTerm {
			t.Errorf("before %q: got %v", rest, got)
		}
		if got, want := sc.Redact(line), "no [redacted:owner-literal]"+rest; got != want {
			t.Errorf("before %q: redacted to %q", rest, got)
		}
	}
	for _, line := range []string{"a" + word, word + "x", "+86 " + word} {
		want := 0
		if line[0] == '+' {
			want = 1
		}
		if got := sc.ScanText("t", line); len(got) != want {
			t.Errorf("%q: got %v", line, got)
		}
	}
}

// covers: A6
func TestKelvinKeepsShortTermBoundary(t *testing.T) {
	t.Parallel()
	const kelvin = "\u212a"
	for _, word := range []string{"zq", "zqv", "q7"} {
		if got := term(t, word).ScanText("t", word+kelvin); len(got) > 0 {
			t.Errorf("%s before the Kelvin sign: got %v", word, got)
		}
	}
	// Every other word beside it is found as before.
	for line, word := range map[string]string{
		kelvin + "zq":   "zq",
		"zqxv" + kelvin: "zqxv",
		"甲乙" + kelvin:   "甲乙",
		"8642" + kelvin: "8642",
		"zq " + kelvin:  "zq",
		"zq-" + kelvin:  "zq",
		"zqv甲" + kelvin: "zqv",
	} {
		if got := term(t, word).ScanText("t", line); len(got) != 1 {
			t.Errorf("%q: got %v", line, got)
		}
	}
}

// covers: A6
func TestRedactKeepsValidUTF8(t *testing.T) {
	t.Parallel()
	const bad = "\ufffd"
	for name, c := range map[string]struct{ word, line, want string }{
		"bad bytes behind":     {"zq" + bad, "a zq\xff\xfe b", "a [redacted:owner-literal] b"},
		"a cut character":      {"zq" + bad, "a zq\xe4\xb8 b", "a [redacted:owner-literal] b"},
		"bad bytes in front":   {bad + "zq", "a \xff\xfezq b", "a [redacted:owner-literal] b"},
		"the character itself": {"zq" + bad, "a zq" + bad + bad + " b", "a [redacted:owner-literal]" + bad + " b"},
		"the sign alone":       {bad, "a \xff\xfe\xfd b", "a [redacted:owner-literal] b"},
	} {
		got := term(t, c.word).Redact(c.line)
		if !utf8.ValidString(got) || got != c.want {
			t.Errorf("%s: redacted to %q, want %q", name, got, c.want)
		}
	}
}

// Reading the shorter word hides nothing that a match starting inside the
// longer reading covers.
func TestNumberTermShorterReadingKeepsTheRest(t *testing.T) {
	t.Parallel()
	sc := term(t, j("8686", "86"))
	line := j("8686", " 86 ", "8686")
	if got := sc.Redact(line); got != "[redacted:owner-literal]" {
		t.Errorf("redacted to %q", got)
	}
}
