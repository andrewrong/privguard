package privguard

import (
	"slices"
	"testing"
)

// writtenBlanks are the written forms of white space that may stand before a
// value without a byte of their own to separate it.
func writtenBlanks() []string {
	return []string{`\n`, `\r`, `\t`, `%20`, `%09`, `%0A`, `%0D`, `%0a`, `\r\n`}
}

// covers: A2
func TestValueAfterEscape(t *testing.T) {
	t.Parallel()
	stored := j("86421", "357")
	cfg := Config{Literals: []string{"zqmarmot"}, Vault: mustLoad(t, vaultDir(t, []string{stored}, "a"))}
	akia := j("AK", "IA", "Q7RK2MXV", "5LPT4WZS")
	values := map[string]struct{ value, kind string }{
		"word":    {"zqmarmot", "owner-literal"},
		"address": {ip(), "ipv4"},
		"email":   {email(), "email"},
		"token":   {akia, "aws-access-token"},
		"vault":   {stored, "real-data"},
	}
	for name, v := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, blank := range writtenBlanks() {
				line := "q=" + blank + v.value + blank + "end"
				bothMasked(t, cfg, line, v.value, v.value, []string{v.kind})
				sc, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				// Only the value goes; the escapes beside it stay.
				if got, want := sc.Redact(line), "q="+blank+"[redacted:"+v.kind+"]"+blank+"end"; got != want {
					t.Errorf("after %s: redacted to %q, want %q", blank, got, want)
				}
			}
		})
	}
	for name, c := range map[string]struct {
		line, want string
		kinds      []string
	}{
		"percent at": {j("to=alice", "%40", "zqcorp.", "zz."), "to=[redacted:email].", []string{"email"}},
		"percent at after a blank": {j("to=%20alice", "%40", "zqcorp.", "zz"), "to=%20[redacted:email]",
			[]string{"email"}},
		"percent colon and slash": {j("u=https", "%3A%2F%2F", "bot", "%3a", "Zq7wVx3n", "%40", "db.zqcorp.", "zz%2Fx"),
			"u=https%3A%2F%2Fbot%3a[redacted:url-credentials]%2Fx", []string{"url-credentials"}},
		"percent slash before an address": {"h=%2F" + ip(), "h=%2F[redacted:ipv4]", []string{"ipv4"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := scanKinds(t, Config{}, c.line)
			// An address shape may run on from the password it follows.
			got = slices.Compact(got)
			if !slices.Equal(got, c.kinds) {
				t.Errorf("got %v, want %v", got, c.kinds)
			}
			if out := Redact(c.line); out != c.want {
				t.Errorf("redacted to %q, want %q", out, c.want)
			}
		})
	}
	// What the line as it is written already held is still found.
	for name, line := range map[string]string{
		"a password with a percent escape":     urlWith("Zq7w%20Vx3n"),
		"a password literal with a line break": j("pass", `word = "Zq7w\nVx3n"`),
		"a windows path":                       j(`C:\Us`, `ers\nobody\tmp`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := scanKinds(t, Config{}, line); len(got) != 1 {
				t.Errorf("got %v, want one finding", got)
			}
		})
	}
}
