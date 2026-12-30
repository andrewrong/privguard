package fake_test

import (
	"strings"
	"testing"
)

// The scanner lets an amount field of a JSON line pass; Text does not.
// Existing behaviour, so no red was possible.
func TestTextStillReplacesAmountFieldNumber(t *testing.T) {
	t.Parallel()
	line := `{"revenue": ` + textMobile + `, "assets": ["` + textMobile + `"]}`
	if got := fakeText(t, line, 1); strings.Contains(got, textMobile) {
		t.Error("the number of the amount field was not replaced")
	}
}
