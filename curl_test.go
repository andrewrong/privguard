package privguard

import (
	"strings"
	"testing"
)

const curlKind = "curl-auth-user"

// shellPassword is a made-up password of a curl command.
func shellPassword(tail string) string { return j("Zq7w", "Vx3n", "Rk9t", tail) }

// covers: A2
func TestCurlPasswordBeforeShellOperator(t *testing.T) {
	t.Parallel()
	first, second := shellPassword("Ab2c"), shellPassword("Xy5d")
	command := func(flag, password string) string { return j("cu", "rl ", flag, " admin:", password) }
	for _, after := range []string{";", "|", "&", ")", "&&", "||", ");", ")|"} {
		for _, flag := range []string{"-u", "--user"} {
			t.Run(flag+" "+after, func(t *testing.T) {
				t.Parallel()
				one := command(flag, first) + after
				two := one + " " + command(flag, second) + after
				bothMasked(t, Config{}, one, first, first, []string{curlKind})
				bothMasked(t, Config{}, two, first, second, []string{curlKind, curlKind})
				// Only the password goes; the operator stays.
				if got := Redact(one); !strings.HasSuffix(got, "]"+after) {
					t.Errorf("redacted to %q, want it to end in %q", got, after)
				}
			})
		}
	}
}

// Inside quotes these characters are part of the password, also where one of
// them follows the closing quote.
//
// covers: A3
func TestQuotedCurlPasswordKeepsOperators(t *testing.T) {
	t.Parallel()
	password := j("Zq7w;", "Vx3n|", "Rk9t&", "Ab)2c")
	for name, argument := range map[string]string{
		"both in double quotes": j(`"admin:`, password, `"`),
		"both in single quotes": j(`'admin:`, password, `'`),
		"password alone":        j(`admin:"`, password, `"`),
	} {
		for _, after := range []string{"", " x", ";", "&& x"} {
			t.Run(name+" before "+after, func(t *testing.T) {
				t.Parallel()
				line := j("cu", "rl -u ", argument, after)
				bothMasked(t, Config{}, line, password, password, []string{curlKind})
				if got, want := Redact(line), j("cu", "rl -u [redacted:", curlKind, "]", after); got != want {
					t.Errorf("redacted to %q, want %q", got, want)
				}
			})
		}
	}
}
