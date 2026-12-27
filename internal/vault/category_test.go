package vault_test

import (
	"slices"
	"testing"

	"github.com/andrewrong/privguard/internal/vault"
)

// A category may be numbered ("total-2"); it must never hold as many digits as
// a value that is stored, as it is written to the file in clear.
func TestCategoryMayHaveFewDigits(t *testing.T) {
	// covers: A1
	t.Parallel()
	home := t.TempDir()
	v := mustOpen(t, home)
	value := vault.Value{Category: "total-2", Text: "1357924.6"}
	mustAdd(t, v, value)
	if got := mustOpen(t, home).Match(value.Text); !slices.Equal(got, []string{value.Category}) {
		t.Error("the value is not recognised after reading the file again")
	}
	for _, category := range []string{"135792", "ab1-3579-2"} {
		if _, err := v.Add(refresh, []vault.Value{{Category: category, Text: "1357924.6"}}); err == nil {
			t.Errorf("the category %q was accepted", category)
		}
	}
}
