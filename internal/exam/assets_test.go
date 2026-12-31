package exam

import (
	"path"
	"slices"
	"strings"
	"testing"
)

// A program that does not look into binary assets any more misses a hit that
// the exam expects.
//
// covers: A6
func TestExamCatchesUnreadAssets(t *testing.T) {
	set := embedded(t)
	// asked: a public case of op expects a refusal of kind for a binary asset
	// whose content passes is.
	asked := func(op, kind string, is func(Case, []string) bool) bool {
		return slices.ContainsFunc(set.Cases, func(c Case) bool {
			return c.Op == op && !c.Private && slices.ContainsFunc(c.allCommits(), func(commit Commit) bool {
				return slices.ContainsFunc(commit.Files, func(f File) bool {
					ext := path.Ext(string(f.Path))
					return f.Binary && slices.Contains([]string{".png", ".jpg", ".gif", ".wav", ".ogg", ".ttf"}, ext) &&
						is(c, texts(f.Lines)) && slices.ContainsFunc(c.Want, func(h Hit) bool {
						return !h.Warn && h.Kind == kind && h.File == string(f.Path)
					})
				})
			})
		})
	}
	holding := func(values func(Case) []Str) func(Case, []string) bool {
		return func(c Case, lines []string) bool {
			return slices.ContainsFunc(texts(values(c)), func(v string) bool {
				return strings.Contains(strings.Join(lines, "\n"), v)
			})
		}
	}
	anything := func(Case, []string) bool { return true }
	for _, op := range []string{opPush, opScan} {
		for kind, is := range map[string]func(Case, []string) bool{
			"github-pat":    anything,
			"private-key":   anything,
			"owner-literal": holding(func(c Case) []Str { return c.Words }),
			"real-data":     holding(func(c Case) []Str { return c.Vault }),
			"binary":        func(_ Case, lines []string) bool { return len(lines) > 0 && strings.HasPrefix(lines[0], "MZ") },
		} {
			if !asked(op, kind, is) {
				t.Errorf("%s: no case with a binary asset that is refused for %s", op, kind)
			}
		}
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}
