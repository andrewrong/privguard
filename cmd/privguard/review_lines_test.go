package main

import (
	"regexp"
	"strings"
	"testing"
)

// Other programs read these lines: docs/compatibility.md lists their fixed
// parts, and review writes them so.
func TestReviewPromisedOutputLines(t *testing.T) {
	// covers: A6
	t.Parallel()
	m := newModel(t, "max_prompt_bytes = 8000", "max_calls = 1")
	m.says("flag", "Quillfeather\tperson\n")
	var out strings.Builder
	review := func() {
		t.Helper()
		out.WriteString(m.review().out)
	}

	// Found, and left for the next run.
	filler := strings.Repeat("long ", 1000)
	write(t, m.repo, "a.txt", "ask Quillfeather "+filler+"\n")
	commit(t, m.repo, "b.txt", filler+"\n")
	review()
	m.says("flag", "")
	review()
	review()

	// Gone, too large and too long.
	write(t, m.repo, "a.txt", "nothing\n")
	write(t, m.repo, "big.txt", strings.Repeat("0123456\n", 1<<17+1))
	commit(t, m.repo, "wide.txt", strings.Repeat("x", 9000)+"\n")
	review()
	review()

	// Never answered well.
	commit(t, m.repo, "c.txt", "two\n")
	m.says("garble", "two")
	for range 8 {
		review()
	}

	_, listed, _ := strings.Cut(compatibility(t), "## Output of review\n")
	listed, _, _ = strings.Cut(listed, "\n## ")
	const (
		id    = `[0-9a-f]{8}`
		place = `(\S+@[0-9a-f]{8}|commit:[0-9a-f]{8}):\d+`
	)
	for form, line := range map[string]string{
		"<place>: <code>: … [<id>]":                            `^` + place + `: person: .+ \[` + id + `\]$`,
		"<place>: no longer at HEAD …":                         `^` + place + `: no longer at HEAD`,
		"… not finished: <n> block …":                          `not finished: \d+ block`,
		"… not reviewed: <place>-<end>: … review dismiss <id>": `not reviewed: ` + place + `-\d+: .+ review dismiss ` + id + `$`,
		"… <file> is too large to read …":                      `big\.txt is too large to read`,
		"… <place> is too long for one call …":                 place + ` is too long for one call`,
	} {
		if !strings.Contains(listed, "`"+form+"`") {
			t.Errorf("docs/compatibility.md does not list %q", form)
		}
		if !regexp.MustCompile(`(?m)` + line).MatchString(out.String()) {
			t.Errorf("no line like %q in:\n%s", form, out.String())
		}
	}
	if done, _ := m.position(); !strings.Contains(m.state(), `"done": "`+done+`"`) || done == "" {
		t.Errorf("the state has no position.done:\n%s", m.state())
	}
}
