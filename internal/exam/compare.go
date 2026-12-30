package exam

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// differences compares the whole list of hits of a case with the expected one.
// A line names rule, kind, file, line, number and refusal or reminder, never
// input of the case.
func (c Case) differences(got []Hit) []string {
	var want tally
	for _, h := range c.Want {
		h.Count = max(h.Count, 1)
		want.count(h)
	}
	var out []string
	for _, h := range want.hits {
		if !slices.Contains(got, h) {
			out = append(out, c.difference("missing", h))
		}
	}
	for _, h := range got {
		if !slices.Contains(want.hits, h) {
			out = append(out, c.difference("unexpected", h))
		}
	}
	slices.Sort(out)
	return out
}

func (c Case) difference(what string, h Hit) string {
	file := h.File
	if !c.mayName(file) {
		file = "(file name withheld)"
	}
	if h.Line > 0 {
		file = fmt.Sprintf("%s:%d", file, h.Line)
	}
	times, effect := "once", "refused"
	if h.Count > 1 {
		times = fmt.Sprintf("%d times", h.Count)
	}
	if h.Warn {
		effect = "reminder"
	}
	return fmt.Sprintf("exam %s: %s: %s %s %s, %s, %s", c.ID, what, h.Rule, h.Kind, file, times, effect)
}

// plainPath is a path that can hold no value: no address, no number.
var plainPath = regexp.MustCompile(`^[a-z._/-]+$`)

// mayName reports whether a file name may be printed. The name a rule did not
// mask, because it no longer works, must not show what the case hides.
func (c Case) mayName(file string) bool {
	switch file {
	case "stdin", "commit", "commit message":
		return true
	}
	if slices.ContainsFunc(c.Want, func(h Hit) bool { return h.File == file }) {
		return true
	}
	hidden := texts(slices.Concat(c.Words, c.Own, c.Vault))
	if !plainPath.MatchString(file) || slices.ContainsFunc(hidden, func(v string) bool { return strings.Contains(file, v) }) {
		return false
	}
	for _, commit := range slices.Concat(c.Base, c.Commits) {
		if slices.ContainsFunc(commit.Files, func(f File) bool { return string(f.Path) == file }) {
			return true
		}
	}
	return false
}
