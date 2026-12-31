package gitleaks

import (
	"io"
	"strings"
	"testing"
)

// counted adds the bytes read of s to total.
type counted struct {
	s     *strings.Reader
	total *int
}

func (c counted) ReadRune() (rune, int, error) {
	r, n, err := c.s.ReadRune()
	*c.total += n
	return r, n, err
}

// The work is the bytes the expressions read, not the time they take.
//
// covers: A1
func TestManyCurlPasswordsLinearWork(t *testing.T) {
	t.Parallel()
	var rule *glRule
	for _, r := range load(t).blocking {
		if r.id == curlUserID {
			rule = r
		}
	}
	if rule == nil || rule.compile() != nil {
		t.Fatal("no curl password rule")
	}
	password := "Zq7w" + "Vx3n" + "Rk9t" + "Ab2c"
	command := "cu" + "rl -u " + "admin" + ":" + password + " https://example.com/a"
	for name, unit := range map[string]string{
		"passwords":          command + " && ",
		"one command":        " -u " + "admin" + ":" + password,
		"flags of no value":  " -u x",
		"flags together":     " -sSu x",
		"escaped quotes":     ` -u \"abc:`,
		"long passwords":     " -u a:/~!+=",
		"double quotes open": ` -u "`,
		"single quotes open": " --user 'abc:",
	} {
		work := func(times int) int {
			line := "cu" + "rl " + strings.Repeat(unit, times)
			total := 0
			rule.curlSubmatches(line, func(s string) io.RuneReader { return counted{strings.NewReader(s), &total} })
			return total
		}
		small, large := work(200), work(400)
		if small == 0 || large > small*5/2 {
			t.Errorf("%s: twice the line takes %d bytes of work after %d", name, large, small)
		}
	}
}
