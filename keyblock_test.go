package privguard

import (
	"strings"
	"testing"
)

// keyLines are a made-up private key over several lines, with the headers of
// an encrypted one.
func keyLines() []string {
	row := strings.Repeat("Zq9x", 16)
	return []string{
		pem(),
		"Proc-Type: 4,ENCRYPTED",
		"DEK-Info: AES-128-CBC," + strings.Repeat("0A", 16),
		"",
		row,
		"an ordinary line between the two ends is part of it",
		"Zq9xZq==",
		keyEnd(),
	}
}

func keyEnd() string { return j("-----E", "ND RSA PRIV", "ATE KEY-----") }

// bodyOf is a part of the body that must be in no output.
func bodyOf() string { return strings.Repeat("Zq9x", 4) }

// The body and the end of a private key are hidden with its first line, by
// every function that hides.
//
// covers: A5
func TestPrivateKeyBodyMasked(t *testing.T) {
	t.Parallel()
	const marker = "[redacted:private-key]"
	text := "before\n  " + strings.Join(keyLines(), "\n  ") + " tail\nafter"
	want := "before\n  " + strings.Join([]string{marker, marker, marker, "", marker, marker, marker, marker}, "\n  ") + " tail\nafter"
	// The empty line keeps the indentation it has.
	if got := Redact(text); got != want {
		t.Errorf("Redact:\n%s", got)
	}
	masker, err := NewMasker(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, names := masker.Mask(text)
	if got != strings.ReplaceAll(want, "redacted", "REDACTED") || len(names) != 7 {
		t.Errorf("Mask: %d names\n%s", len(names), got)
	}
	lines, err := NewLineRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	hidden := strings.Join([]string{"before", Placeholder, Placeholder, Placeholder, "  ", Placeholder, Placeholder, Placeholder, Placeholder, "after"}, "\n")
	if got, n := lines.Redact(text); got != hidden || n != 7 {
		t.Errorf("LineRedactor: %d\n%s", n, got)
	}
	if got, n, err := (SecretsChecker{}).Check(text); err != nil || got.String() != hidden || n != 7 {
		t.Errorf("SecretsChecker: %d %v\n%s", n, err, got)
	}

	// Written in one line, the line breaks as a backslash and n.
	row := strings.Repeat("Zq9x", 16)
	for name, body := range map[string]string{
		"plain":   `\n` + row + `\nZq9xZq==\n`,
		"headers": `\r\nProc-Type: 4,ENCRYPTED\r\n\r\n` + row + `\r\n`,
		"twice":   `\\n` + row + `\\nZq9xZq==\\n`,
		"slash":   `\n` + row + `\/` + row + `\n`,
	} {
		one := `{"k":"` + pem() + body + keyEnd() + `\n","u":"a"}`
		want := `{"k":"` + marker + `\n","u":"a"}`
		if got := Redact(one); got != want {
			t.Errorf("one line, %s: %s", name, strings.ReplaceAll(got, bodyOf(), "<body>"))
		}
		if got, _ := masker.Mask(one); strings.Contains(got, bodyOf()) {
			t.Errorf("one line, %s: Mask leaves the body", name)
		}
		if !has(Scan("a.json", []byte(one)), "private-key") {
			t.Errorf("one line, %s: not reported", name)
		}
	}

	// A piece that was cut off holds the body and the end only.
	piece := "log\n" + row + "\nZq9xZq==\n" + keyEnd() + "\nnext step"
	cut := "log\n" + Placeholder + "\n" + Placeholder + "\n" + Placeholder + "\nnext step"
	if got, n, err := (SecretsChecker{}).Check(piece); err != nil || got.String() != cut || n != 3 {
		t.Errorf("SecretsChecker, a cut piece: %d %v\n%s", n, err, got)
	}
	if got := Redact(row + `\n` + keyEnd()); strings.Contains(got, bodyOf()) {
		t.Errorf("a cut piece in one line stays")
	}

	// Public keys and certificates are not affected.
	for _, label := range []string{"PUBLIC KEY", "CERTIFICATE"} {
		public := j("-----BEG", "IN ", label, "-----\n") + row + j("\n-----E", "ND ", label, "-----")
		if got := Redact(public); got != public {
			t.Errorf("%s is masked", label)
		}
	}
}
