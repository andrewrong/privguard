package review

import (
	"strings"
	"testing"
)

// The names in a mark are judged once more before they are sent, like all that
// comes from the repository; the words of privguard around them are not.
func TestCheckJudgesNamesOfMark(t *testing.T) {
	// covers: A2
	t.Parallel()
	block := Block{Number: 1, Commit: "0123456789", Name: "a.fake.json", mark: &mark{names: `"zqterm"`, hidden: 1}}
	b := Batch{rows: []row{{block: &block}}}
	for term, stops := range map[string]bool{"zqterm": true, "verified": false, "kept": false, "named": false} {
		sc, err := newScanner([]string{term}, nil)
		if err != nil {
			t.Fatal(err)
		}
		err = b.check(sc)
		if stops != (err != nil) {
			t.Errorf("%s: %v", term, err)
		}
		if err != nil && !strings.Contains(err.Error(), "the heading of a.fake.json") {
			t.Errorf("%s: the error does not name the place: %v", term, err)
		}
	}
}
