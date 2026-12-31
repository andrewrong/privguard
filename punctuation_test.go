package privguard

import (
	"strings"
	"testing"
)

// sharedTailTokens are made-up tokens of rules that end a token the same way,
// by the id of their rule.
func sharedTailTokens() map[string]string {
	hexes := j("9f3a1c7e5b2d8046", "e1a9c3f7b5d20864")
	return map[string]string{
		"npm-access-token":    j("np", "m_", "q7Rk2mXv9LpT4wZs8NcB", "1hJd6FgY3aQe5UoI"),
		"pulumi-api-token":    j("pu", "l-", hexes, "7c1e9a3f"),
		"digitalocean-pat":    j("do", "p_v1_", hexes, hexes),
		"stripe-access-token": j("sk_", "live_", "q7Rk2mXv9LpT4wZs8NcB"),
		"gcp-api-key":         j("AI", "za", "q7Rk2mXv9LpT4wZs8NcB", "1hJd6FgY3aQe5Uo"),
	}
}

// covers: A1
func TestTokenBeforePunctuation(t *testing.T) {
	t.Parallel()
	afters := []string{"&", ")", "]", "}", ",", ":", "|", "<", ">", "#", `\`, ".", ". Next", "),", "&x=1"}
	for kind, token := range sharedTailTokens() {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			for _, after := range afters {
				line := "see (" + token + after
				if got := scanKinds(t, Config{}, line); strings.Join(got, ",") != kind {
					t.Errorf("before %q: got %v", after, got)
				}
				if got, want := Redact(line), "see ([redacted:"+kind+"]"+after; got != want {
					t.Errorf("before %q: redacted to %q", after, got)
				}
			}
		})
	}
}
