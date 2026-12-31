package privguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// termsSeeds are words lists of odd bytes; the words are made up.
var termsSeeds = []string{
	"", "\ufeff", "\r\r\n", "\x00", "\xff\xfe", "\xfe\xff\x00a", "\xff\xfez\x00q\x00\n\x00",
	"zq \xb4\xfa\n", "caf\xe9\n", "\xed\xa0\x80\n", "a\u200b\n\u2060\n", "(?i)[\\Q\n*+?{1000}\n",
	"zq\x01\x7f\n", "000 000-0000\n", "+86 00000000000x\n", "\U0001F600\u200d\U0001F600\n",
	strings.Repeat("0", 1<<16), strings.Repeat("zq", 1<<12),
}

// loadNeverPanics runs what reads and compiles a words list over data.
func loadNeverPanics(t *testing.T, data []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "terms.txt")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	StateOfTerms(path)
	terms, err := LoadTerms(path)
	if err != nil {
		return
	}
	r, err := NewLineRedactor(terms)
	if err != nil {
		t.Fatalf("a list that loads does not compile: %d term(s)", len(terms))
	}
	r.Redact("some text 000")
}

// covers: A5
func FuzzLoadTerms(f *testing.F) {
	for _, s := range termsSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(loadNeverPanics)
}

// covers: A5
func TestLoadTermsNeverPanics(t *testing.T) {
	t.Parallel()
	for _, s := range termsSeeds {
		loadNeverPanics(t, []byte(s))
	}
	// A caller that reads a list itself gets an error that holds no word.
	_, err := NewLineRedactor([]string{"zqword \xff"})
	if err == nil || strings.Contains(err.Error(), "zqword") {
		t.Errorf("NewLineRedactor of a word that is not UTF-8: %v; want an error without the word", err)
	}
}
