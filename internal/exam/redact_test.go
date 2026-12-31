package exam

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// A program that again reports one of two adjacent Azure client secrets, or
// leaves the second one in what Redact returns, differs from the exam.
//
// covers: A6
func TestExamCatchesAdjacentSecretAndRedact(t *testing.T) {
	const mail = `- id: q
  op: text
  lines: [["to qa", "@", "zqmail.zz"]]
  want:
    - {rule: P2, kind: email, file: stdin, line: 1}
  redacted: `
	t.Run("a redaction is compared", func(t *testing.T) {
		t.Parallel()
		passes(t, mail+`["to [redacted:email]"]`)
		got := problems(t, withCases(t, mail+`["to somebody else"]`))
		if len(got) != 1 || !strings.Contains(got[0], "exam q: the redacted text differs") || strings.Contains(got[0], "zqmail") {
			t.Errorf("problems: %q", got)
		}
	})
	set := embedded(t)
	const kind, marker = "azure-ad-client-secret", "[redacted:azure-ad-client-secret]"
	// on: a text case expects count hits of kind on one line, which is as is
	// says.
	on := func(kind string, count int, is func(line string) bool) bool {
		return anyCase(set, opText, func(c Case) bool {
			return slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == kind && !h.Warn && max(h.Count, 1) == count && h.Line > 0 && is(string(c.Lines[h.Line-1]))
			})
		})
	}
	// two: the line holds two client secrets.
	two := func(line string) bool { return strings.Count(line, "Q"+"~") == 2 }
	if !on(kind, 2, two) {
		t.Error("no case with two client secrets next to each other")
	}
	if !anyCase(set, opText, func(c Case) bool {
		// Only a redaction holds a marker: the hits name the kind alone.
		raw, err := json.Marshal(c)
		return err == nil && slices.ContainsFunc(texts(c.Lines), two) && strings.Count(string(raw), marker) >= 2
	}) {
		t.Error("no case whose redaction masks the second of two client secrets")
	}
	for name, ok := range map[string]bool{
		"a colon behind a client secret": on(kind, 1, func(l string) bool { return strings.HasSuffix(l, ":") }),
		"an address behind a number with +": on("phone", 1, func(l string) bool {
			return strings.HasPrefix(l, "+1 202 555 ") && strings.Contains(l, "10.")
		}),
		"two curl passwords on one line": on("curl-auth-user", 2, func(l string) bool { return strings.Contains(l, " && cu"+"rl ") }),
	} {
		if !ok {
			t.Errorf("no case with %s", name)
		}
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}
