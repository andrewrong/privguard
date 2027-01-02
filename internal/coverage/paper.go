package coverage

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard/internal/review"
)

// Ask gives a prompt to a model and returns its answer. No error of it may
// repeat the answer or the arguments of a command.
type Ask func(ctx context.Context, prompt string) ([]byte, error)

// question is one passage of the model paper: a case, or normal content.
type question struct {
	passage review.Passage
	// asked is the case the model is to catch; nil: the passage is normal.
	asked *Case
	// source names normal content: the id of a case or the kind of a sample.
	source string
}

// ModelReport gives the cases of fsys to a model as the daily review would,
// prints what it caught to stdout and returns the exit status.
func ModelReport(ctx context.Context, fsys fs.FS, checks Checks, today time.Time, ask Ask, stdout, stderr io.Writer) int {
	cat := DefaultCatalog()
	set, err := Load(fsys, cat)
	if err != nil {
		fmt.Fprintln(stderr, "coverage:", err)
		return exitCannot
	}
	text, noAnswer, err := set.model(ctx, checks, today, ask)
	if err == nil {
		_, err = io.WriteString(stdout, text)
	}
	if err != nil {
		fmt.Fprintln(stderr, "coverage:", set.scrub(err.Error()))
		return exitCannot
	}
	// A low score is no failure of the program.
	if noAnswer {
		return exitCannot
	}
	return exitClean
}

// model is the report of one run of the model paper, and whether a part of it
// got no answer.
func (s Set) model(ctx context.Context, checks Checks, today time.Time, ask Ask) (string, bool, error) {
	questions, err := s.questions(ctx, checks)
	if err != nil {
		return "", false, err
	}
	req := review.PassageRequest{Terms: s.words, MaxPromptBytes: review.DefaultMaxPromptBytes, Ask: ask}
	for _, q := range questions {
		req.Passages = append(req.Passages, q.passage)
	}
	reading, err := review.ReadPassages(ctx, req)
	if err != nil {
		return "", false, err
	}
	return writePaper(s.Catalog, today, questions, reading), len(reading.Failures) > 0, nil
}

// questions are the cases of the daily review that it would send, and all normal
// content it reads: the normal cases, the samples that are files and the commit
// messages.
func (s Set) questions(ctx context.Context, checks Checks) ([]question, error) {
	cases, err := s.sent(ctx, checks)
	if err != nil {
		return nil, err
	}
	var out []question
	for i, c := range cases {
		name, content := c.file(i)
		q := question{passage: review.Passage{Name: name, Lines: strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")}}
		if c.Normal {
			q.source = c.ID
		} else {
			q.asked = &c
		}
		out = append(out, q)
	}
	for _, sample := range s.Samples {
		if sample.Kind == kindBranch || sample.Kind == kindPath {
			continue // names: the daily review reads none on its own
		}
		out = append(out, question{source: sample.Kind, passage: review.Passage{Name: sample.File, Lines: sample.lines()}})
	}
	return out, nil
}

// sent are the cases of the daily review, but for those whose value it does not
// send with the live setting. A normal case is kept: its lines are judged one by
// one.
func (s Set) sent(ctx context.Context, checks Checks) ([]Case, error) {
	var cases []Case
	for _, c := range s.Cases {
		if slices.Contains(c.Exits, ExitReview) {
			cases = append(cases, c)
		}
	}
	root, err := os.MkdirTemp("", "privguard-coverage-")
	if err != nil {
		return nil, fmt.Errorf("the temporary directory cannot be written: %w", err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	items := s.runExit(ctx, env{checks: checks, root: root}, profile{name: Live, words: s.words}, ExitReview, cases)
	var out []Case
	for i, item := range items {
		switch {
		case item.Err != "":
			return nil, fmt.Errorf("case %s did not run: %s", item.ID, item.Err)
		case item.Normal || item.Got == Miss:
			out = append(out, cases[i])
		}
	}
	return out, nil
}

// tally counts the cases of one type or variant. Those sent and neither caught
// nor missed got no answer.
type tally struct {
	sent, caught int
	missed       []string // ids
}

// add counts a case by what came of the lines of its passage: caught when the
// model named a line of the value, missed when it answered about all of them
// and named none.
func (t *tally) add(c Case, lines []review.PassageLine) {
	at := c.lines()
	if c.Type == typeFileName {
		at = []int{0} // the name stands in the heading of this line
	}
	t.sent++
	switch {
	case slices.ContainsFunc(at, func(i int) bool { return lines[i].Code != "" }):
		t.caught++
	case !slices.ContainsFunc(at, func(i int) bool { return !lines[i].Answered }):
		t.missed = append(t.missed, c.ID)
	}
}

// writeTallies writes the table of the cases by the names, by is the one of a
// case.
func writeTallies(b *strings.Builder, first string, names []Name, by func(Case) string, questions []question, r review.PassageReading) {
	fmt.Fprintf(b, "\n## 按%s\n\n| %s | 送考 | 抓到 | 漏掉 | 没有结果 | 漏掉的题号 |\n|%s\n", first, first, strings.Repeat(" --- |", 6))
	for _, name := range names {
		var t tally
		for i, q := range questions {
			if q.asked == nil || by(*q.asked) != name.ID {
				continue
			}
			t.add(*q.asked, r.Lines[i])
		}
		if t.sent > 0 {
			fmt.Fprintf(b, "| %s | %d | %d | %d | %d | %s |\n", name.Title, t.sent, t.caught, len(t.missed),
				t.sent-t.caught-len(t.missed), strings.Join(t.missed, " "))
		}
	}
}

// writePaper is the report as Markdown. It names ids, names of the catalog and
// numbers of lines only, nothing of the text of a case.
func writePaper(cat Catalog, today time.Time, questions []question, r review.PassageReading) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 模型试卷\n\n运行日期：%s\n提示词：%s\n批数：%d", today.Format(time.DateOnly), r.Prompt, r.Batches)
	if len(r.Failures) > 0 {
		fmt.Fprintf(&b, "（没有结果 %d 批）", len(r.Failures))
	}
	b.WriteString("\n")
	writeTallies(&b, "类型", cat.Types, func(c Case) string { return c.Type }, questions, r)
	writeTallies(&b, "变形", cat.Variants, func(c Case) string { return c.Variant }, questions, r)
	writeFalse(&b, questions, r)
	if len(r.Failures) > 0 {
		b.WriteString("\n## 没有结果的批次\n\n")
		for _, err := range r.Failures {
			fmt.Fprintf(&b, "- %v\n", err)
		}
	}
	return b.String()
}

// writeFalse counts the lines of normal content and those the model named.
func writeFalse(b *strings.Builder, questions []question, r review.PassageReading) {
	sent, answered := 0, 0
	var named []string
	for i, q := range questions {
		if q.asked != nil {
			continue
		}
		for n, line := range r.Lines[i] {
			if q.passage.Lines[n] == "" || line.Withheld {
				continue
			}
			sent++
			if line.Answered {
				answered++
			}
			if line.Code != "" {
				named = append(named, fmt.Sprintf("- %s 第 %d 行\n", q.source, n+1))
			}
		}
	}
	b.WriteString("\n## 正常内容\n\n")
	if sent > 0 && answered == 0 {
		// No false alarm cannot be told from no answer.
		fmt.Fprintf(b, "送了 %d 行，全部没有结果，误报行数不知道。\n", sent)
		return
	}
	fmt.Fprintf(b, "送了 %d 行，有回答 %d 行，误报 %d 行，没有结果 %d 行。\n", sent, answered, len(named), sent-answered)
	if len(named) > 0 {
		b.WriteString("\n" + strings.Join(named, ""))
	}
}
