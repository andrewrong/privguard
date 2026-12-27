package vault_test

import "testing"

func TestCandidatesFromLine(t *testing.T) {
	// covers: A3
	t.Parallel()
	for _, c := range []struct {
		name, stored, line string
		want               bool
	}{
		{"whole of a grouped number", "1357924.6", "paid $1,357,924.60 in full", true},
		{"whole with underscores", "1357924", "n := 1_357_924", true},
		{"negative in parentheses", "1357924.6", "net (1,357,924.60);", true},
		{"glued currency", "1357924.6", "合计1357924.60元。", true},
		{"no leading zero", "0.1357924", "rate=.1357924", true},
		{"after dots", "1357924", "and so on...1357924", true},
		{"end of a sentence", "1357924", "it was 1357924.", true},

		{"first of a list", "1357924.6", "1357924.60,246813.5,975318", true},
		{"middle of a list", "246813.5", "1357924.60,246813.5,975318", true},
		{"last of a list", "975318", "1357924.60,246813.5,975318", true},
		{"list that reads as one number, whole", "246813579", "246,813,579", true},
		{"grouped number in a list", "1357924.6", "5,1,357,924.60,20", true},
		{"quoted list", "246813.5", `["1357924.60","246813.5"]`, true},

		{"whole id", "AB-135792-246813", "ref AB-135792-246813.", true},
		{"id written together", "AB-135792-246813", "ref ab135792246813", true},
		{"id with spaces", "AB-1357-2468", "ref AB 1357 2468 closed", true},
		{"first segment", "135792", "ref AB-135792-246813", true},
		{"last segment", "246813", "ref AB-135792-246813", true},
		{"segment with letters", "XY246813", "ref 135792-XY246813", true},
		{"id of digits, whole", "1357-2468-1357", "card 1357-2468-1357", true},
		{"id in a file name", "AB135792", "out/report_AB135792.csv", true},

		{"digits inside a hash", "135792", "sum 9f135792ab", false},
		{"digits at the end of a word", "135792", "sum deadbeef135792", false},
		{"digits inside a longer number", "135792", "13579246", false},
		{"fraction", "135792", "0.135792", false},
		{"whole part", "135792", "135792.46", false},
		{"numbers of two words", "1357924", "1357, 924", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := hits(holding(t, c.stored), c.line); got != c.want {
				t.Errorf("%q in %q: recognised %v, want %v", c.stored, c.line, got, c.want)
			}
		})
	}
}
