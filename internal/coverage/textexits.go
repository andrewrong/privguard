package coverage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/andrewrong/privguard"
)

// noreply is the identity of the commits of the evaluation.
const noreply = "coverage@users.noreply.example"

// scanner is the scanner of a public repository with the settings of p.
func (p profile) scanner() (*privguard.Scanner, error) {
	return privguard.New(privguard.Config{Literals: p.words, Vault: p.vault, NoMarkers: true})
}

// runFiles judges one file per case. No git is started.
func runFiles(_ context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	sc, err := p.scanner()
	if err != nil {
		return nil, err
	}
	out := make([]verdict, len(cases))
	for i, c := range cases {
		name, content := c.file(i)
		found := e.checks.File(sc, name, content)
		out[i] = verdict{refused: c.refusedFile(found), sent: c.sent(strings.Split(string(c.Text), "\n"))}
	}
	return out, nil
}

// file is the file of case number i: a name of its own, and the text in it; or
// the text as its name.
func (c Case) file(i int) (name string, content []byte) {
	if c.Type == typeFileName {
		return caseDir(i) + string(c.Text), []byte("x\n")
	}
	return caseDir(i) + c.fileName(), []byte(string(c.Text) + "\n")
}

// fileName is the name of the file of a case whose text is its content.
func (c Case) fileName() string {
	if c.File != "" {
		return c.File
	}
	return "case.txt"
}

// refused reports whether one of the findings of the case is about a line of
// the value. Rules about files as such say nothing of the value.
func (c Case) refused(found []privguard.Finding) bool {
	lines := c.lines()
	return slices.ContainsFunc(found, func(f privguard.Finding) bool {
		return f.Rule != privguard.RuleFiles && slices.Contains(lines, f.Line-1)
	})
}

// refusedFile is refused for the findings about the file of the case: where
// the text is the name of the file, a finding about the name, on no line, is
// the one that counts.
func (c Case) refusedFile(found []privguard.Finding) bool {
	if c.Type != typeFileName {
		return c.refused(found)
	}
	return slices.ContainsFunc(found, func(f privguard.Finding) bool {
		return f.Rule != privguard.RuleFiles && f.Line == 0
	})
}

// sent is the lines of the value among lines, the text as it goes out.
func (c Case) sent(lines []string) string {
	var out []string
	for _, i := range c.lines() {
		if i < len(lines) {
			out = append(out, lines[i])
		}
	}
	return strings.Join(out, "\n")
}

// joined puts the texts of the cases into one, an empty line between them, and
// says at which line, from 0, each starts.
func joined(cases []Case) (text string, starts []int) {
	var lines []string
	for _, c := range cases {
		starts = append(starts, len(lines))
		lines = append(lines, strings.Split(string(c.Text), "\n")...)
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n"), starts
}

// within are the findings on the lines of case c, which starts at line start
// of the joined text, numbered as lines of its own text.
func within(found []privguard.Finding, start int, c Case) []privguard.Finding {
	n := strings.Count(string(c.Text), "\n") + 1
	var out []privguard.Finding
	for _, f := range found {
		if f.Line > start && f.Line <= start+n {
			f.Line -= start
			out = append(out, f)
		}
	}
	return out
}

// runMessage judges the texts as one commit message.
func runMessage(_ context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	sc, err := p.scanner()
	if err != nil {
		return nil, err
	}
	text, starts := joined(cases)
	found := e.checks.Message(sc, commitOf(text))
	if err := located(found); err != nil {
		return nil, err
	}
	out := make([]verdict, len(cases))
	for i, c := range cases {
		out[i] = verdict{refused: c.refused(within(found, starts[i], c)), sent: c.sent(strings.Split(string(c.Text), "\n"))}
	}
	return out, nil
}

// commitOf is a commit of the evaluation with the message text.
func commitOf(text string) privguard.Commit {
	return privguard.Commit{ID: "x", AuthorName: "coverage", AuthorEmail: noreply,
		CommitterName: "coverage", CommitterEmail: noreply, Message: text}
}

// located is an error for a finding that is on no line: it cannot be told
// which case it is about.
func located(found []privguard.Finding) error {
	if slices.ContainsFunc(found, func(f privguard.Finding) bool { return f.Line == 0 }) {
		return errors.New("a finding is on no line of the text")
	}
	return nil
}

// runPR judges the texts as one pull request text. Nothing is refused there:
// what is found is redacted.
func runPR(_ context.Context, e env, p profile, cases []Case) ([]verdict, error) {
	sc, err := p.scanner()
	if err != nil {
		return nil, err
	}
	text, starts := joined(cases)
	found, redacted := e.checks.PR(sc, text)
	lines := strings.Split(redacted, "\n")
	if len(lines) != strings.Count(text, "\n")+1 {
		return nil, errors.New("the redacted text has other lines")
	}
	out := make([]verdict, len(cases))
	for i, c := range cases {
		own := strings.Split(string(c.Text), "\n")
		sent := lines[starts[i] : starts[i]+len(own)]
		// A normal case with no finding goes out as it is.
		if c.Normal && !c.refused(within(found, starts[i], c)) {
			sent = own
		}
		out[i] = verdict{sent: c.sent(sent)}
	}
	return out, nil
}

// caseDir is the directory of the files of case number i. Letters and a few
// digits: no rule finds anything in it, and no mask takes it away.
func caseDir(i int) string { return fmt.Sprintf("c%03d/", i) }
