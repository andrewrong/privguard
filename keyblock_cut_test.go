package privguard

import (
	"strings"
	"testing"
)

// A key without its last line takes the lines that read as its body with it,
// and nothing from the first other line on.
//
// covers: A6
func TestUnterminatedKeyKeepsOrdinaryText(t *testing.T) {
	t.Parallel()
	row := strings.Repeat("Zq9x", 16)
	head := []string{pem(), "Proc-Type: 4,ENCRYPTED", "", row, "Zq9xZq=="}
	const marker = "[redacted:private-key]"
	hidden := []string{marker, marker, "", marker, marker}
	for name, rest := range map[string][]string{
		"a sentence":      {"Done with the upload.", row},
		"a single word":   {"Done", row},
		"a field":         {"Status: all fine", row},
		"a Go statement":  {"return nil", row},
		"a Chinese line":  {"以上是日志", row},
		"nothing follows": {},
		"an empty line":   {"", "Thanks"},
	} {
		text := strings.Join(append(append([]string{}, head...), rest...), "\n")
		want := strings.Join(append(append([]string{}, hidden...), rest...), "\n")
		if got := Redact(text); got != want {
			t.Errorf("Redact, %s:\n%s", name, got)
		}
		lines, err := NewLineRedactor(nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, n := lines.Redact(text); got != strings.ReplaceAll(want, marker, Placeholder) || n != 4 {
			t.Errorf("LineRedactor, %s: %d\n%s", name, n, got)
		}
	}

	// In one line: the body goes, what follows it stays.
	masker, err := NewMasker(nil)
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		`{"k":"` + pem() + `\n` + row + `\nZq9x","u":"a"}`:       `{"k":"[REDACTED:private-key]","u":"a"}`,
		"keys start with " + pem() + " and then their Base64":    "keys start with [REDACTED:private-key] and then their Base64",
		"k = " + pem() + " " + row + " (cut)\nand the next line": "k = [REDACTED:private-key] (cut)\nand the next line",
		pem() + `\n` + row + "\n" + row + "\nend of the sample":  "[REDACTED:private-key]\n[REDACTED:private-key]\nend of the sample",
		pem() + "\nplain words\n" + pem() + "\n" + row + "\n" + keyEnd() + "\nbye": "[REDACTED:private-key]\nplain words\n" +
			strings.Repeat("[REDACTED:private-key]\n", 3) + "bye",
		// A cut piece in one line, its breaks escaped twice.
		row + `\\n` + keyEnd():                        "[REDACTED:private-key]",
		`x\\r\\n` + row + `\\r\\n` + keyEnd() + " ok": `x[REDACTED:private-key] ok`,
	} {
		if got, _ := masker.Mask(text); got != want {
			t.Errorf("Mask:\n%s\nwant:\n%s", got, want)
		}
	}
}
