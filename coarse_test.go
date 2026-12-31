package privguard

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// watched is a Scanner of words, and the number of times it was about to run
// the expression of one: pre is asked right before an expression reads a
// content, both for the whole content and for a line. Findings cannot tell
// this, as a later, gated step drops what an ungated one let through.
func watched(t *testing.T, words ...string) (*Scanner, *int) {
	t.Helper()
	sc := mustScanner(t, Config{Literals: words})
	runs := new(int)
	for i := range sc.rules {
		if sc.rules[i].kind == KindTerm {
			sc.rules[i].pre = func(string) bool { *runs++; return true }
		}
	}
	return sc, runs
}

// wordsKept is the number of word rules that the step over the whole of text
// keeps for its lines.
func wordsKept(sc *Scanner, text string) int {
	n := 0
	for _, r := range sc.matching(text).rules {
		if r.kind == KindTerm {
			n++
		}
	}
	return n
}

func TestTermGateSkipsAbsentTerms(t *testing.T) {
	// covers: A1
	t.Parallel()
	sc, runs := watched(t, "zorblat", "星桥计划", "q7", j("4815", "1623"), "48,151.50")
	for _, text := range []string{"", "plain words, 12 items", "zorbla t 481516 2\nsecond line"} {
		if got := candidateWords(sc, text); len(got) != 0 {
			t.Errorf("%q: candidates %d, want none", text, len(got))
		}
		sc.matching(text)
		sc.ScanText("t", text)
		if *runs != 0 {
			t.Errorf("%q: %d run(s) of the expression of an absent word", text, *runs)
		}
	}
}

func TestTermGateUsedForAssetsAndLines(t *testing.T) {
	// covers: A4
	t.Parallel()
	words := []string{"zorblat", j("4815", "1623")}
	const absent, present = "plain words, 12 items", "a zorblat here"
	for name, check := range map[string]func(sc *Scanner, text string){
		"asset":      func(sc *Scanner, text string) { sc.Scan("a.png", []byte(assetBytes(text))) },
		"text file":  func(sc *Scanner, text string) { sc.Scan("a.txt", []byte(text+"\nsecond line\n")) },
		"added line": func(sc *Scanner, text string) { sc.scanLine("a.go", "a.go", 1, text) },
		"mask":       func(sc *Scanner, text string) { sc.Redact(text) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sc, runs := watched(t, words...)
			check(sc, absent)
			if *runs != 0 {
				t.Errorf("%d run(s) of the expression of an absent word", *runs)
			}
			check(sc, present)
			if *runs == 0 {
				t.Error("the expression of a word that is there never ran")
			}
		})
	}
	// The step over a whole content, as assets and text files hand it over.
	for name, content := range map[string]func(text string) string{
		"asset bytes":  func(text string) string { return assetBytes(text) },
		"spaced asset": func(text string) string { return spaced([]byte(assetBytes(text))) },
		"text file":    func(text string) string { return text + "\nsecond line\n" },
	} {
		t.Run("whole "+name, func(t *testing.T) {
			t.Parallel()
			sc, runs := watched(t, words...)
			if n := wordsKept(sc, content(absent)); n != 0 || *runs != 0 {
				t.Errorf("%d word(s) kept after %d run(s), want none", n, *runs)
			}
			if n := wordsKept(sc, content(present)); n != 1 {
				t.Errorf("%d word(s) kept, want the one that is there", n)
			}
		})
	}
}

// candidateWords are the expressions of the words that text may hold.
func candidateWords(sc *Scanner, text string) []string {
	var out []string
	for _, r := range sc.candidates(text) {
		if r.kind == KindTerm {
			out = append(out, r.re.String())
		}
	}
	return out
}

// The gate keeps what the expressions already find, so this passes without one.
func TestTermGateKeepsPossibleTerms(t *testing.T) {
	t.Parallel()
	number := j("4815", "1623")
	for name, c := range map[string]struct{ word, text string }{
		"as written":            {"zorblat", "a zorblat here"},
		"capitals":              {"zorblat", "ZORBLAT"},
		"inside letters":        {"zorblat", "xzorblatx"}, // the boundary is not the gate's
		"Kelvin sign for k":     {"kask", "\u212aas\u212a"},
		"word with Kelvin sign": {"\u212aask", "KASK"},
		"long s":                {"kask", "ka\u017fk"},
		"word with long s":      {"ka\u017fk", "kaSk"},
		"final sigma":           {"οδοσ", "ΟΔΟ\u03c2"},
		"micro sign":            {"\u00b5zorb", "\u039cZORB"},
		"sharp s":               {"straße", "STRA\u1e9eE"},
		"Chinese":               {"星桥计划", "见星桥计划"},
		"beside bad bytes":      {"zorblat", "\xff\x00ZorBlat\xf3"},
		"replacement character": {"zq\ufffd", "zq\xff"},
		"number, spaces":        {number, "no 4815 1623."},
		"number, commas":        {number, "48,151,623 yuan"},
		"number, dashes":        {number, "4815-1623"},
		"number, prefix":        {number, "+86 " + number},
		"separated word":        {"4815-1623", "x=" + number},
		"prefixed word":         {"+86 " + number, "x=" + number},
		"decimals":              {"48,151.50", "paid 48151.50"},
		"short number":          {"482", "a_482"},
		"few digits":            {"1-2", "x 1-2"},
		"phrase":                {"zq alias", "the ZQ Alias"},
		"second line":           {"zorblat", "one\nzorblat"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sc := mustScanner(t, Config{Literals: []string{c.word}})
			if got := candidateWords(sc, c.text); len(got) != 1 {
				t.Errorf("%q in %q: candidates %d, want the word", c.word, c.text, len(got))
			}
		})
	}
}

// ungated is sc running the expression of every word on every content.
func ungated(sc *Scanner) *Scanner {
	cp := *sc
	cp.rules = slices.Clone(sc.rules)
	for i := range cp.rules {
		cp.rules[i].needle = ""
	}
	return &cp
}

// The reference is the same scanner without the gate, so this compares the two.
func TestTermGateChangesNoFinding(t *testing.T) {
	t.Parallel()
	number := j("4815", "1623")
	words := []string{"zorblat", "kask", "οδοσ", "\u00b5zorb", "straße", "星桥计划", "q7", "ab_ab", "zq alias",
		"zq\ufffd", number, "48,151.50", "+86 " + "4815 2342", "482", "1-2", "zorb7 8"}
	pieces := append(slices.Clone(words),
		"ZORBLAT", "Zorblat", "\u212aa\u017f\u212a", "KASK", "ΟΔΟ\u03c2", "\u039cZORB", "STRA\u1e9eE", "Q7", "ZQ Alias",
		"4815", "1623", "48", "151", "623", ".50", "2342", "+86", "0086", "86", "星桥", "计划", "zorb", "lat", "ab",
		" ", " ", ",", "-", ".", "_", "/", "=", "\n", "\t", "x", "X", "9", "Name", "的",
		"\x00", "\xff", "\u212a", "\u017f", " "+gitleaksAllow+" ", j(" privguard:", "allow zq "))
	sc := mustScanner(t, Config{Literals: words, AllowReasons: []string{"zq"}})
	all := ungated(sc)
	random := rand.New(rand.NewPCG(1, 2))
	seen := map[string]bool{}
	for range 4000 {
		var b strings.Builder
		for range 1 + random.IntN(10) {
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		text := b.String()
		for name, pair := range map[string][2][]Finding{
			"ScanText":  {sc.ScanText("t", text), all.ScanText("t", text)},
			"scanLine":  {sc.scanLine("a.go", "a.go", 1, text), all.scanLine("a.go", "a.go", 1, text)},
			"scanAsset": {sc.scanAsset("a.png", "a.png", []byte(text)), all.scanAsset("a.png", "a.png", []byte(text))},
		} {
			if !slices.Equal(pair[0], pair[1]) {
				t.Fatalf("%s of %q: %v, without the gate %v", name, text, pair[0], pair[1])
			}
		}
		masked := all.Redact(text)
		if got := sc.Redact(text); got != masked {
			t.Fatalf("Redact of %q: %q, without the gate %q", text, got, masked)
		}
		for _, r := range all.rules {
			if r.kind == KindTerm && len(r.hits(text, true)) > 0 {
				seen[r.re.String()] = true
			}
		}
	}
	if len(seen) != len(words) {
		t.Errorf("the samples hold %d of %d words: they show too little", len(seen), len(words))
	}
}
