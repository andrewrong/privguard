package privguard

import (
	"fmt"
	"strings"
	"testing"
)

func TestTermPatternInvalidWordNotLeaked(t *testing.T) {
	// covers: A5
	t.Parallel()
	const secret = "zorblat"
	for _, word := range []string{secret + "\xff", "\xc3(" + secret, "4821\xfe" + secret} {
		said := func() (said string) {
			defer func() {
				if r := recover(); r != nil {
					said = fmt.Sprint(r)
				}
			}()
			TermPattern(word)
			return ""
		}()
		if strings.Contains(said, secret) {
			t.Error("the panic of TermPattern holds the word")
		}
		if said != "" {
			t.Error("TermPattern panics on a word that is not UTF-8")
		}
	}
	_, err := New(Config{Literals: []string{secret + "\xff"}})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("New: want an error without the word, got one: %v", err != nil)
	}
}
