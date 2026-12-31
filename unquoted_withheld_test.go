package privguard

import (
	"slices"
	"testing"
)

// An unquoted password of a configuration file does not leave the machine for a
// review either.
//
// covers: A3
func TestUnquotedPasswordSameEverywhereWithheld(t *testing.T) {
	t.Parallel()
	text := CommittedText{Path: "app.yaml", Lines: textLines("user: a\n" + j("pass", ": ") + j("qhzkw", "mbrtv") + "\n")}
	if got := mustScanner(t, Config{}).Withheld(text); !slices.Equal(got, []bool{false, true}) {
		t.Errorf("withheld %v", got)
	}
}
