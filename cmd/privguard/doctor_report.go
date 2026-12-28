package main

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// level says what a remark means for the pushes; the most serious comes first.
type level int

const (
	problem level = iota // a push goes unchecked or is refused, or a hook does not run
	unknown              // it could not be found out
	hint                 // worth knowing
	fine
)

func (l level) String() string { return [...]string{"problem", "unknown", "hint", "ok"}[l] }

type remark struct {
	level level
	text  string
	// unprotected says that a push does not pass through check-push at all.
	unprotected bool
}

// section is what was found out about one repository.
type section struct {
	title string
	// global marks the section that is about no repository.
	global  bool
	remarks []remark
}

func (s *section) add(l level, format string, args ...any) {
	s.remarks = append(s.remarks, remark{level: l, text: fmt.Sprintf(format, args...)})
}

// diagnosis is the result of doctor. No remark holds an address or a word of
// the lists; mask hides what a rule matches in a path.
type diagnosis struct {
	mask     func(string) string
	sections []section
	// The numbers of directories that were not entered.
	excluded, skipped int
}

func (d *diagnosis) count(l level) int {
	n := 0
	for _, s := range d.sections {
		for _, r := range s.remarks {
			if r.level == l {
				n++
			}
		}
	}
	return n
}

// unprotected is the number of repositories that have a directory whose pushes
// do not pass through check-push.
func (d *diagnosis) unprotected() int {
	n := 0
	for _, s := range d.sections {
		if !s.global && slices.ContainsFunc(s.remarks, func(r remark) bool { return r.unprotected }) {
			n++
		}
	}
	return n
}

func (d *diagnosis) code() int {
	if d.count(problem) > 0 {
		return exitFinding
	}
	if d.count(unknown) > 0 {
		return exitUnfinished
	}
	return exitClean
}

func (d *diagnosis) print(w io.Writer) {
	for _, s := range d.sections {
		fmt.Fprintln(w, d.line(s.title))
		remarks := slices.Clone(s.remarks)
		slices.SortStableFunc(remarks, func(a, b remark) int { return int(a.level - b.level) })
		for _, r := range remarks {
			text := r.text
			if r.unprotected {
				text = "NOT PROTECTED: " + text
			}
			fmt.Fprintf(w, "  %v: %s\n", r.level, d.line(text))
		}
	}
	totals := fmt.Sprintf("%s, %d unknown, %s", plural(d.count(problem), "problem"), d.count(unknown), plural(d.count(hint), "hint"))
	switch n := d.unprotected(); {
	case n == 1:
		totals += ", 1 repository not protected"
	case n > 1:
		totals += fmt.Sprintf(", %d repositories not protected", n)
	}
	fmt.Fprintf(w, "privguard doctor: %s; not entered: %d excluded directories, %d skipped directories (.git, node_modules)\n",
		totals, d.excluded, d.skipped)
}

// line is text as one line of the report: masked, and only then quoted when a
// path in it has a character that would not print as itself.
func (d *diagnosis) line(text string) string {
	text = d.mask(text)
	if strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsGraphic(r) }) {
		return strconv.QuoteToGraphic(text)
	}
	return text
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
