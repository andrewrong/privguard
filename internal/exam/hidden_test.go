package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that again leaves unchecked what follows a control character in a
// commit message, the other headers of a commit, or what follows a signature
// misses a hit that the exam expects.
//
// covers: A7
func TestExamCatchesHiddenCommitText(t *testing.T) {
	set := embedded(t)
	const address, end = "@" + "zqmail.zz", "-----END PGP SIGNATURE-----"
	// follows: the address is in text behind mark, where nothing else is.
	follows := func(text, mark string) bool {
		before, after, found := strings.Cut(text, mark)
		return found && !strings.Contains(before, address) && strings.Contains(after, address)
	}
	wants := func(c Case, file string) bool {
		return slices.ContainsFunc(c.Want, func(h Hit) bool { return !h.Warn && h.Kind == "email" && h.File == file })
	}
	message := func(mark string) func(Case) bool {
		return func(c Case) bool {
			return wants(c, "commit message") && slices.ContainsFunc(c.Commits, func(m Commit) bool {
				return follows(string(m.Message), mark)
			})
		}
	}
	header := func(mark string) func(Case) bool {
		return func(c Case) bool {
			return wants(c, "commit header") && slices.ContainsFunc(c.Commits, func(m Commit) bool {
				return follows(strings.Join(texts(m.Headers), "\n"), mark)
			})
		}
	}
	for what, is := range map[string]func(Case) bool{
		"a NUL in a message": message("\x00"),
		"a forged record separator": func(c Case) bool {
			// The address stands where the id of the forged record would.
			return wants(c, "commit message") && slices.ContainsFunc(c.Commits, func(m Commit) bool {
				before, _, found := strings.Cut(string(m.Message), "\x1f\x1f\x1f\x1f\x1f")
				return found && follows(before, "\x1e")
			})
		},
		"an unknown header": header("zqnote "),
		"the text behind a signature": func(c Case) bool {
			return wants(c, "commit header") && slices.ContainsFunc(c.Commits, func(m Commit) bool {
				_, after, found := strings.Cut(strings.Join(texts(m.Headers), "\n"), end)
				return found && strings.Contains(after, address)
			})
		},
		"the text behind a signature of a tag": func(c Case) bool {
			return slices.ContainsFunc(c.Tags, func(tag Tag) bool {
				return wants(c, "tag:"+tag.Name+" message") && follows(string(tag.Message), end)
			})
		},
	} {
		if !anyCase(set, opPush, is) {
			t.Errorf("no case with a hit in %s", what)
		}
	}
	noProblems(t)
}
