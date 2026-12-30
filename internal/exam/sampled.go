package exam

import (
	"slices"
	"strings"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// sampled are the gitleaks rules with a sample: a case expects a hit of the
// rule's kind and the rule itself matches a line of that case. The kind alone
// does not tell, since a rule of privguard may report under the same name.
func (s Set) sampled(gl *gitleaks.Set) map[string]bool {
	out := map[string]bool{}
	for _, c := range s.Cases {
		expected := map[string]bool{}
		for _, h := range c.Want {
			expected[h.Kind] = true
		}
		c.inputLines(func(path, line string) {
			for _, m := range gl.Blocking(path, line) {
				if expected[m.ID] {
					out[m.ID] = true
				}
			}
			// The advisory rule reports under a kind of its own.
			if expected["generic-secret"] && gl.Generic(line) {
				out["generic-api-key"] = true
			}
		})
	}
	return out
}

// inputLines calls line with every line a case gives to the program, and the
// path of the file it is from ("" for none).
func (c Case) inputLines(line func(path, text string)) {
	other := append(texts(c.Lines), string(c.Ref))
	for _, commit := range slices.Concat(c.Base, c.Commits) {
		for _, f := range commit.Files {
			for _, l := range f.Lines {
				line(string(f.Path), string(l))
			}
		}
		other = append(other, string(commit.Author), string(commit.Committer), string(commit.Message))
	}
	for _, t := range c.Tags {
		other = append(other, t.Name, string(t.Tagger), string(t.Message))
	}
	for _, text := range other {
		for _, l := range strings.Split(text, "\n") {
			line("", l)
		}
	}
}
