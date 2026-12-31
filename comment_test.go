package privguard

import (
	"slices"
	"testing"
)

func TestTermsTrailingComment(t *testing.T) {
	// covers: A4
	t.Parallel()
	list := "zorblat # why\nqvexa\t# tab\nplumdor　# full width\n星桥计划  ## two\nC#\nzq#1 #x\ngrim# tail\n"
	got, err := LoadTerms(wordsAt(t, list))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"zorblat", "qvexa", "plumdor", "星桥计划", "C#", "zq#1", "grim# tail"}
	if !slices.Equal(got, want) {
		t.Errorf("LoadTerms = %q, want %q", got, want)
	}
}
