package vault_test

import (
	"slices"
	"testing"
	"time"

	"github.com/andrewrong/privguard/internal/vault"
)

// refresh is the time given to Add.
var refresh = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func mustOpen(t *testing.T, home string) *vault.Vault {
	t.Helper()
	v, err := vault.Open(home, "example")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return v
}

func mustAdd(t *testing.T, v *vault.Vault, values ...vault.Value) vault.Result {
	t.Helper()
	res, err := v.Add(refresh, values)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	return res
}

// holding is a new vault that holds texts, all of the category "total".
func holding(t *testing.T, texts ...string) *vault.Vault {
	t.Helper()
	v := mustOpen(t, t.TempDir())
	for _, text := range texts {
		if res := mustAdd(t, v, vault.Value{Category: "total", Text: text}); res.Skipped != 0 {
			t.Fatalf("%q was not stored", text)
		}
	}
	return v
}

func hits(v *vault.Vault, line string) bool { return slices.Equal(v.Match(line), []string{"total"}) }
