package privguard

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// termPlaces are the findings of a listed word, as printed.
func termPlaces(found []Finding) []string {
	var out []string
	for _, f := range found {
		if f.Kind == KindTerm {
			out = append(out, f.String())
		}
	}
	return out
}

func TestTimeZoneSameEverywhere(t *testing.T) {
	// covers: A4
	t.Parallel()
	terms := []string{zoneCity}
	text := "tz = " + zoneName + "\nhome = " + zoneCity
	sc, err := New(Config{Literals: terms})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := NewLineRedactor(terms)
	if err != nil {
		t.Fatal(err)
	}
	problems, err := FieldProblems(terms, "body", text)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 1 {
		t.Errorf("FieldProblems: %q, want one for the second line", problems)
	}
	for name, found := range map[string][]Finding{
		"ScanText": sc.ScanText("t", text),
		"Scan":     sc.Scan("t.md", []byte(text)),
	} {
		if len(found) != 1 || found[0].Line != 2 {
			t.Errorf("%s: %v, want the second line only", name, found)
		}
	}
	if got, want := sc.Redact(text), "tz = "+zoneName+"\nhome = "+termMark; got != want {
		t.Errorf("Redact: %q, want %q", got, want)
	}
	if got, n := redactor.Redact(text); got != "tz = "+zoneName+"\n"+Placeholder || n != 1 {
		t.Errorf("LineRedactor: %q (%d)", got, n)
	}
	held := sc.Withheld(CommittedText{Lines: []CommittedLine{{Number: 1, Text: "tz = " + zoneName}, {Number: 2, Text: zoneCity}}})
	if !slices.Equal(held, []bool{false, true}) {
		t.Errorf("Withheld: %v, want the second line only", held)
	}

	// A repository: a file, a commit message and an annotated tag with the
	// name only, then the same with the word alone.
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("checkout", "-q", "-b", "work")
	r.commit("use "+zoneName, noreplyAddr, map[string]string{"a.txt": "tz = " + zoneName + "\n"})
	r.git("tag", "-a", "-m", "built in "+zoneName, "v1")
	input := r.line("refs/heads/work", zeroID) + r.line("refs/tags/v1", zeroID)
	if err := r.push(PushCheck{Terms: terms}, input); err != nil {
		t.Errorf("PushCheck of the name: %v", err)
	}
	found, err := ScanPublication(t.Context(), r.dir, terms)
	if err != nil || len(found) != 0 {
		t.Errorf("ScanPublication of the name: %v, %v", found, err)
	}
	base := r.rev("main")
	list := filepath.Join(t.TempDir(), "terms.txt")
	if err := os.WriteFile(list, []byte(zoneCity+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (PushGate{TermsPath: list}).Check(t.Context(), r.dir, base, r.rev("work")); err != nil {
		t.Errorf("PushGate of the name: %v", err)
	}

	r.commit("use "+zoneCity, noreplyAddr, map[string]string{"a.txt": "tz = " + zoneName + "\n" + zoneCity + "\n"})
	var refused *Refusal
	if err := r.push(PushCheck{Terms: terms}, r.line("refs/heads/work", zeroID)); !errors.As(err, &refused) {
		t.Fatalf("PushCheck of the word alone: %v", err)
	}
	if got := termPlaces(refused.Findings); len(got) != 2 {
		t.Errorf("PushCheck: %q, want the added line and the message", got)
	}
	found, err = ScanPublication(t.Context(), r.dir, terms)
	if err != nil {
		t.Fatal(err)
	}
	// The tree, the added line and the message.
	if got := termPlaces(found); len(got) != 3 {
		t.Errorf("ScanPublication: %q, want three", got)
	}
}
