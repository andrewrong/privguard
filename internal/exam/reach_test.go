package exam

import (
	"slices"
	"strings"
	"testing"
)

// anyCase: some case of op for a public repository satisfies is.
func anyCase(set Set, op string, is func(Case) bool) bool {
	return slices.ContainsFunc(set.Cases, func(c Case) bool { return c.Op == op && !c.Private && is(c) })
}

// refuses: the case expects a refusal of kind.
func refuses(c Case, kind string) bool {
	return slices.ContainsFunc(c.Want, func(h Hit) bool { return !h.Warn && h.Kind == kind })
}

// noProblems: the program as it is answers every case of the exam.
func noProblems(t *testing.T) {
	t.Helper()
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}

// A program that stops looking for the words or the fingerprinted values in the
// names of files misses a hit that the exam expects.
//
// covers: A1
func TestExamCatchesUncheckedFileNames(t *testing.T) {
	set := embedded(t)
	for _, op := range []string{opPush, opScan} {
		for kind, values := range map[string]func(Case) []Str{
			"owner-literal": func(c Case) []Str { return c.Words },
			"real-data":     func(c Case) []Str { return c.Vault },
		} {
			if !anyCase(set, op, func(c Case) bool {
				return refuses(c, "path-"+kind) && slices.ContainsFunc(c.Commits, func(m Commit) bool {
					return slices.ContainsFunc(m.Files, func(f File) bool {
						return slices.ContainsFunc(texts(values(c)), func(v string) bool { return strings.Contains(string(f.Path), v) })
					})
				})
			}) {
				t.Errorf("%s: no case with a %s in the name of a file", op, kind)
			}
		}
	}
	noProblems(t)
}

// A program whose scan leaves out other branches, commits only a tag reaches or
// the names of tags misses a hit that the exam expects.
//
// covers: A2
func TestExamCatchesNarrowerScan(t *testing.T) {
	set := embedded(t)
	expects := func(c Case, commits []Commit) bool {
		return slices.ContainsFunc(commits, func(m Commit) bool {
			return slices.ContainsFunc(m.Files, func(f File) bool {
				return slices.ContainsFunc(c.Want, func(h Hit) bool { return !h.Warn && h.File == string(f.Path) })
			})
		})
	}
	for what, is := range map[string]func(Case) bool{
		"another branch": func(c Case) bool {
			return slices.ContainsFunc(c.Branches, func(b Branch) bool { return expects(c, b.Commits) })
		},
		"a commit only a tag reaches": func(c Case) bool {
			return slices.ContainsFunc(c.Tags, func(tag Tag) bool { return expects(c, tag.Commits) })
		},
		"a tag name": func(c Case) bool {
			// The name alone holds the word: the tagger does not.
			return refuses(c, "name-owner-literal") && slices.ContainsFunc(c.Tags, func(tag Tag) bool {
				return slices.ContainsFunc(texts(c.Words), func(v string) bool {
					return strings.Contains(tag.Name, v) && !strings.Contains(string(tag.Tagger), v)
				})
			})
		},
	} {
		if !anyCase(set, opScan, is) {
			t.Errorf("no scan case with a hit in %s", what)
		}
	}
	noProblems(t)
}

// A program that looks at the outermost tag of a nest only misses a hit that
// the exam expects.
//
// covers: A3
func TestExamCatchesSkippedNestedTag(t *testing.T) {
	set := embedded(t)
	for _, op := range []string{opPush, opScan} {
		if !anyCase(set, op, func(c Case) bool {
			return slices.ContainsFunc(c.Tags, func(tag Tag) bool {
				// Only the inner message can bring the hit.
				return tag.Inner != nil && slices.ContainsFunc(c.Want, func(h Hit) bool {
					return !h.Warn && h.File == "tag:"+tag.Inner.Name+" message"
				})
			})
		}) {
			t.Errorf("%s: no case with a hit in the message of a nested tag", op)
		}
	}
	noProblems(t)
}
