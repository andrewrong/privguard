package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that again misses a curl password with a semicolon right behind it
// differs from the exam.
//
// covers: A5
func TestExamCatchesCurlPasswordBeforeOperator(t *testing.T) {
	set := embedded(t)
	const kind = "curl-auth-user"
	if !anyCase(set, opText, func(c Case) bool {
		return slices.ContainsFunc(c.Want, func(h Hit) bool {
			if h.Kind != kind || h.Warn || h.Line == 0 {
				return false
			}
			// The line ends in the password and the semicolon.
			line := string(c.Lines[h.Line-1])
			last := line[strings.LastIndex(line, " ")+1:]
			return strings.Contains(line, "cu"+"rl -u ") && strings.Contains(last, ":") && strings.HasSuffix(last, ";")
		})
	}) {
		t.Error("no case with a curl password that a semicolon follows")
	}
	noProblems(t)
}
