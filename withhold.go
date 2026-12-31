package privguard

import (
	"slices"
	"strings"
)

// Withheld says for each line of t whether it must not leave the machine: a
// rule matches it, one that only advises or reminds included, it is part of a
// private key, or t is a file of a forbidden kind. No marker and no
// Config.Fingerprints exempts a line, and a rule for one type of file applies
// to all of them.
//
// It serves the command of this repository and is not part of what
// docs/compatibility.md promises: a later 1.x may change or remove it.
func (sc *Scanner) Withheld(t CommittedText) []bool {
	out := make([]bool, len(t.Lines))
	forbidden := t.Path != "" && slices.ContainsFunc(checkFileKnown(t.Path, nil, nil),
		func(f Finding) bool { return f.Kind == "forbidden-file" })
	texts := make([]string, len(t.Lines))
	for i, l := range t.Lines {
		texts[i] = l.Text
	}
	strict := sc.matching(strings.Join(texts, "\n"))
	strict.noMarks, strict.prints = true, nil
	for i, text := range texts {
		out[i] = forbidden || t.Lines[i].InKey || unquotedIn(t.Path, text) || len(strict.within(t.Lines[i].InCurl).scanLine("", "", 0, text)) > 0 ||
			strict.gl.MayBeGeneric(text) && strict.gl.Generic(text) ||
			testPath(t.Path) && preciseAmount(text)
	}
	return out
}
