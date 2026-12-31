package privguard

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
)

// The words of these tests are made up.
const (
	firstWord  = "Quillharbor"
	secondWord = "vantrel"
)

// wordsAt writes data as the global words list of a new config directory.
func wordsAt(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "words", "global.txt")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// replaced is how many lines of text the list at path replaces.
func replaced(t *testing.T, path, text string) int {
	t.Helper()
	_, n, err := TermsChecker{Path: path}.Check(text)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// covers: A1
func TestTermsFirstWordAfterBOM(t *testing.T) {
	t.Parallel()
	for name, data := range map[string]string{
		"LF":   "\ufeff" + firstWord + "\n" + secondWord + "\n",
		"CRLF": "\ufeff" + firstWord + "\r\n" + secondWord + "\r\n",
		"only": "\ufeff" + firstWord,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if n := replaced(t, wordsAt(t, data), "about "+firstWord+" today"); n != 1 {
				t.Errorf("replaced %d line(s), want 1", n)
			}
		})
	}
}

// covers: A4
func TestStateOfTermsIgnoresBOM(t *testing.T) {
	t.Parallel()
	for name, data := range map[string]string{
		"BOM and comments":   "\ufeff# none\n\n# yet\n",
		"BOM and CR":         "\ufeff# none\r\r",
		"BOM only":           "\ufeff",
		"zero width comment": "\u200b# none\n\u2060\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := wordsAt(t, data)
			if got := StateOfTerms(path); got != TermsEmpty {
				t.Errorf("StateOfTerms = %d, want TermsEmpty", got)
			}
			if terms, err := LoadTerms(path); err != nil || len(terms) != 0 {
				t.Errorf("LoadTerms = %d term(s), %v; want none", len(terms), err)
			}
		})
	}
}

// covers: A2
func TestTermsHiddenCharactersAndCR(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"CR only":    "# list\r" + firstWord + "\r" + secondWord + "\r",
		"mixed ends": "# list\r\n" + firstWord + "\r" + secondWord + "\n",
		"BOM mid":    "# list\n\ufeff" + firstWord + "\n" + secondWord + "\ufeff\n",
	}
	for _, z := range []string{"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"} {
		cases["zero width "+strconv.QuoteToASCII(z)] = "# list\n" + z + firstWord[:3] + z + firstWord[3:] + z + "\n " + z + " " + secondWord + " " + z + " \n"
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := wordsAt(t, data)
			text := "about " + firstWord + " today\nand " + secondWord + ".\nnothing here"
			if n := replaced(t, path, text); n != 2 {
				t.Errorf("replaced %d line(s), want 2", n)
			}
		})
	}
}

// utf16Of is s in UTF-16, the bytes of each unit in the given order.
func utf16Of(s string, order binary.ByteOrder) string {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		order.PutUint16(b[:], u)
		out = append(out, b[:]...)
	}
	return string(out)
}

// covers: A3
func TestTermsNotUTF8Refused(t *testing.T) {
	t.Parallel()
	list := firstWord + "\n" + secondWord + "\n"
	for name, data := range map[string]string{
		"UTF-16LE with BOM":    utf16Of("\ufeff"+list, binary.LittleEndian),
		"UTF-16BE with BOM":    utf16Of("\ufeff"+list, binary.BigEndian),
		"UTF-16LE without BOM": utf16Of(list, binary.LittleEndian),
		"UTF-16BE without BOM": utf16Of(list, binary.BigEndian),
		"GBK":                  firstWord + " \xb4\xfa\xba\xc5\n",
		"Latin-1":              firstWord + " caf\xe9\n",
		"NUL":                  firstWord + "\x00\n",
		"in a comment":         "# caf\xe9\n" + firstWord + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := wordsAt(t, data)
			terms, err := LoadTerms(path)
			if err == nil || terms != nil {
				t.Fatalf("LoadTerms = %d term(s), error %v; want only an error", len(terms), err)
			}
			_, errAll := LoadTermsAll("", path)
			_, _, errCheck := TermsChecker{Path: path}.Check("about " + firstWord)
			errGate := PushGate{TermsPath: path}.Check(t.Context(), t.TempDir(), "base", "head")
			for _, err := range []error{err, errAll, errCheck, errGate} {
				if err == nil {
					t.Fatal("no error")
				}
				said := err.Error()
				if !strings.Contains(said, "words/global.txt") || !strings.Contains(said, "not UTF-8") {
					t.Errorf("error %q does not say which file is not UTF-8", said)
				}
				if strings.Contains(said, firstWord) || strings.Contains(said, secondWord) || strings.Contains(said, filepath.Dir(filepath.Dir(path))) {
					t.Errorf("error %q holds a word or the directory", said)
				}
			}
			if got := StateOfTerms(path); got != TermsUnreadable {
				t.Errorf("StateOfTerms = %d, want TermsUnreadable", got)
			}
		})
	}
}
