package privguard

import "testing"

func termHits(t *testing.T, term, line string) int {
	t.Helper()
	sc, err := New(Config{Literals: []string{term}, NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range sc.ScanText("t", line) {
		if f.Kind == "owner-literal" {
			n++
		}
	}
	return n
}

func TestNumericWordIgnoresSeparatorsAndPrefix(t *testing.T) {
	t.Parallel()
	plain := "4815" + "1623"
	for _, c := range []struct{ term, line string }{
		{plain, "total 48,151,623 yuan"},
		{plain, "no 4815 1623."},
		{plain, "no 4815-1623"},
		{plain, "+86" + plain},
		{plain, "+86 " + "4815 1623"},
		{"48,151,623", "x=" + plain},
		{"4815-1623", "x=" + plain},
		{"+86 " + "4815 1623", "x=" + plain},
		{"48,151,623.50", "paid " + plain + ".50"},
	} {
		if termHits(t, c.term, c.line) == 0 {
			t.Errorf("term %q: no hit in %q", c.term, c.line)
		}
	}
}

func TestNumericWordStaysWholeAndPlainWordsUnchanged(t *testing.T) {
	t.Parallel()
	plain := "4815" + "1623"
	for _, c := range []struct{ term, line string }{
		{plain, "id 9" + plain},
		{plain, plain + "9"},
		{plain, "4815.1623"},
		{plain, "x" + plain},
		{"48,151,623.50", "paid " + plain + "50"},
		{"zq alias", "zq-alias"},
		{"zq-alias", "zqalias"},
		{"zq12-34", "zq1234"},
		{"1-2", "12"}, // too few digits to be treated as a number
	} {
		if n := termHits(t, c.term, c.line); n != 0 {
			t.Errorf("term %q: %d hit(s) in %q", c.term, n, c.line)
		}
	}
}
