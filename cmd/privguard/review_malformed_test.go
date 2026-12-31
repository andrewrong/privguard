package main

import (
	"strings"
	"testing"
)

// covers: A1
func TestReviewMalformedOrigin(t *testing.T) {
	t.Parallel()
	const host, account = "example.com", "zqacct"
	const base = "https://" + host + "/" + account + "/zqtool"
	for name, c := range map[string]struct{ origin, line string }{
		"a bad byte in the repository": {base + "%FF", ""},
		"a bad byte in the account":    {"https://" + host + "/" + account + "%FF/zqtool", ""},
		"a bad byte in the host":       {"https://" + host + "%FF/" + account + "/zqtool", ""},
		"a bad byte as it is":          {"git" + "@" + host + ":" + account + "/zqtool\xff", ""},
		"an escaped control character": {base + "%01", base + "\x01"},
		// What stands before the line break is an address of its own.
		"a line break": {base + "\nzq", base},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newModel(t)
			git(t, m.repo, "config", "remote.origin.url", c.origin)
			line := c.line
			if line == "" {
				line = base
			}
			commit(t, m.repo, "b.txt", line+"\n")
			got := m.review()
			got.want(t, name, 0)
			// The prompt writes a control character as its escape.
			sent := strings.ReplaceAll(line, "\x01", `\x01`)
			if !strings.Contains(m.material(1), "\n1: "+sent+"\n") {
				t.Errorf("the material lacks the line %q as it is:\n%s", line, m.material(1))
			}
			for _, secret := range []string{account, host} {
				if strings.Contains(got.out+got.err, secret) {
					t.Errorf("the output repeats %q:\n%s%s", secret, got.out, got.err)
				}
			}
		})
	}
}
