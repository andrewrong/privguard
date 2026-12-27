package vault_test

import (
	"testing"

	"github.com/andrewrong/privguard/internal/vault"
)

func TestNormalizeVariantsMatch(t *testing.T) {
	// covers: A1
	t.Parallel()
	for name, spellings := range map[string][]string{
		"decimal": {
			"1357924.6", "1357924.60", "1357924.600", "001357924.6",
			"1,357,924.60", "1_357_924.60", "1'357'924.6", "1’357’924.6", "1 357 924.60", "1\u202f357\u202f924.60",
			"+1357924.6", "-1357924.6", "\u22121357924.6", "1357924.6-", "(1,357,924.60)", "(1_357_924.60)",
			"$1,357,924.60", "-$1,357,924.60", "$-1,357,924.60", "($1,357,924.60)", "HK$1,357,924.60", "￥1357924.6", "€ 1357924.6",
			"USD 1,357,924.60", "1,357,924.60 usd", "CNY1357924.6", "1357924.60元", "1357924.6 USDT",
		},
		"integer":          {"1357920", "1,357,920", "1357920.", "1357920.00", "$1,357,920.00", "01357920"},
		"below one":        {"0.0135792", ".0135792", "-0.01357920", "$0.0135792"},
		"id":               {"AB-1357-2468", "ab13572468", "AB 1357 2468", "ab_1357_2468", "Ab1357-2468"},
		"digits in groups": {"1357-2468-1357", "135724681357", "1357 2468 1357"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, stored := range spellings {
				v := holding(t, stored)
				for _, written := range spellings {
					if !hits(v, written) {
						t.Errorf("stored as %q, not recognised as %q", stored, written)
					}
					if res := mustAdd(t, v, vault.Value{Category: "total", Text: written}); res.Added != 0 {
						t.Errorf("%q has another fingerprint than %q", written, stored)
					}
				}
			}
		})
	}
	t.Run("different values differ", func(t *testing.T) {
		t.Parallel()
		v := holding(t, "1357924.6", "AB-1357-2468")
		for _, other := range []string{"1357924.06", "13579246", "1357924", "135792.46", "1,35,7924.6", "AC-1357-2468", "13572468"} {
			if got := v.Match(other); got != nil {
				t.Errorf("%q was taken for a stored value: %q", other, got)
			}
		}
	})
}

func TestShortValuesAreNotStored(t *testing.T) {
	// covers: A2
	t.Parallel()
	for _, c := range []struct {
		text   string
		stored bool
	}{
		{"13579", false},
		{"135792", true},
		{"1357900", false},
		{"1,357,920", true},
		{"0.0013579", false},
		{"0.00135792", true},
		{"0013579.00", false},
		{"$135.79", false},
		{"$1,357.92", true},
		{"100000", false},
		{"100000.5", true},
		{"0", false},
		{"AB-13579", false},
		{"AB-135792", true},
		{"AB-000001", true}, // every digit of an id counts
		{"FAKE-TEXT", false},
		{"", false},
	} {
		t.Run(c.text, func(t *testing.T) {
			t.Parallel()
			v := mustOpen(t, t.TempDir())
			want := vault.Result{Skipped: 1}
			if c.stored {
				want = vault.Result{Added: 1}
			}
			if got := mustAdd(t, v, vault.Value{Category: "total", Text: c.text}); got != want {
				t.Errorf("add: got %+v, want %+v", got, want)
			}
			if got := hits(v, c.text); got != c.stored {
				t.Errorf("recognised: %v, want %v", got, c.stored)
			}
		})
	}
}
