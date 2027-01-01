package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that passes a listed word by itself, or in what only looks like a
// time zone name, differs from the exam.
//
// covers: A6
func TestExamCatchesWiderTimeZoneException(t *testing.T) {
	set := embedded(t)
	// No full name is written out here.
	continent, city := "Eu"+"rope", "Lis"+"bon"
	name := continent + "/" + city
	listed := func(c Case) bool {
		return slices.Contains(texts(c.Words), continent) && slices.Contains(texts(c.Words), city)
	}
	// hidden: a case lists both halves and expects the line refused, and
	// masked by Redact.
	hidden := func(is func(line, redacted string) bool) bool {
		return anyCase(set, opText, func(c Case) bool {
			return listed(c) && len(c.Redacted) == len(c.Lines) && slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == "owner-literal" && !h.Warn && h.Line > 0 &&
					is(string(c.Lines[h.Line-1]), string(c.Redacted[h.Line-1]))
			})
		})
	}
	has := func(part string) func(string, string) bool {
		return func(line, _ string) bool { return strings.Contains(line, part) }
	}
	for what, is := range map[string]func(string, string) bool{
		"the continent alone": func(l, _ string) bool { return strings.Contains(l, continent) && !strings.Contains(l, city) },
		"the city alone":      func(l, _ string) bool { return strings.Contains(l, city) && !strings.Contains(l, continent) },
		"a word beside the name": func(l, r string) bool {
			return strings.Contains(l, name+" "+city) && strings.Contains(r, name+" [redacted:")
		},
		"a city that is not there":    has(continent + "/Nowhere"),
		"a city of another continent": has("As" + "ia/" + city),
		"a name in the wrong case":    has(continent + "/" + strings.ToLower(city)),
		"a name in wrong capitals":    has("EuR" + "ope/" + city),
		"a name that goes on":         has(name + "_"),
		"a name with a letter before": has("x" + name),
		"a name in a longer path":     has("data/" + name),
		"a name with a file ending":   has(name + ".json"),
	} {
		if !hidden(is) {
			t.Errorf("no refused case with %s", what)
		}
	}
	if !anyCase(set, opText, func(c Case) bool {
		in := c.input()
		return listed(c) && len(c.Want) == 0 && slices.Equal(c.Redacted, c.Lines) &&
			strings.Contains(in, name) && strings.Contains(in, "zoneinfo/"+name)
	}) {
		t.Error("no case in which the words pass within a name")
	}
	noProblems(t)
}
