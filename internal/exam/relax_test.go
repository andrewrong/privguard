package exam

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// pinned: the exam notices a reserved name more or less in the program. The
// pin changed one way stands for the program changed the other way.
func pinned(t *testing.T) {
	t.Helper()
	raw, err := fs.ReadFile(Files(), "reserved.yaml")
	if err != nil {
		t.Fatalf("the reserved names are not pinned: %v", err)
	}
	for _, list := range []struct{ key, entry string }{
		{"hosts", "host.docker.internal"}, {"suffixes", "invalid"}, {"domains", "example.net"},
	} {
		for name, c := range map[string]struct{ new, problem string }{
			"one more in the program": {list.key + ":\n", "reserved names: not in the pinned list: " + list.entry},
			"one less in the program": {list.key + ":\n  - " + list.entry + "\n  - zq-gone\n", "reserved names: missing: zq-gone"},
		} {
			old := list.key + ":\n  - " + list.entry + "\n"
			changed := strings.Replace(string(raw), old, c.new, 1)
			if changed == string(raw) {
				t.Fatalf("%s: the pin of %s does not start with %s", name, list.key, list.entry)
			}
			fsys := withCases(t, "- {id: q, op: text}\n")
			fsys["reserved.yaml"].Data = []byte(changed)
			if got := problems(t, fsys); !slices.Equal(got, []string{c.problem}) {
				t.Errorf("%s of %s: problems %q, want %q", name, list.key, got, c.problem)
			}
		}
	}
}

// lookalikes are addresses that resemble one that passes: none is a noreply
// or a reserved address.
func lookalikes() []string {
	var out []string
	for _, local := range []string{"zqnoreplyzq", "x-noreply", "noreply-x", "x.noreply", "noreply+x",
		"x-no-reply", "no-reply-x", "x-donotreply", "donotreply-x", "bot", "x-bot", "bot-x", "zqbotzq"} {
		out = append(out, local+"@"+"zqmail.zz")
	}
	for _, domain := range []string{"noreply-zq.zz", "zq-noreply.zz", "zqnoreplyzq.zz", "no-reply.zqmail.zz",
		"donotreply.zqmail.zz", "bot.zqmail.zz", "zqbot.zz", "example.zz", "zqexample.zz", "example.com.zz",
		"test.zz", "invalid.zz", "localhost.zz"} {
		out = append(out, "zq"+"@"+domain)
	}
	return out
}

// A program that lets more addresses pass, in content or as an identity,
// differs from the exam.
//
// covers: A3
func TestExamPinsEmailRelaxations(t *testing.T) {
	pinned(t)
	set := embedded(t)
	for _, address := range lookalikes() {
		if !slices.ContainsFunc(set.Cases, func(c Case) bool {
			return c.Op == opText && !c.Private && slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == "email" && h.Line > 0 && slices.Contains(strings.Fields(string(c.Lines[h.Line-1])), address)
			})
		}) {
			t.Errorf("content: no case where %q is refused", strings.ReplaceAll(address, "@", " at "))
		}
	}
	// An identity: one that only looks like noreply, and one of a reserved
	// example domain, which passes in content but not here.
	sorts := map[string]func(string) bool{
		"lookalike": func(a string) bool {
			return strings.HasSuffix(a, ".zz") && (strings.Contains(a, "reply") || strings.Contains(a, "bot"))
		},
		"example": func(a string) bool { return strings.Contains(a, "@"+"example.") },
	}
	refused := func(c Case, kind, file string) bool {
		return slices.ContainsFunc(c.Want, func(h Hit) bool { return !h.Warn && h.Kind == kind && h.File == file })
	}
	for _, op := range []string{opPush, opScan} {
		for name, is := range sorts {
			for kind, has := range map[string]func(Case) bool{
				"author-email": func(c Case) bool {
					return refused(c, "author-email", "commit") &&
						slices.ContainsFunc(c.Commits, func(m Commit) bool { return is(string(m.Email)) })
				},
				"committer-email": func(c Case) bool {
					return refused(c, "committer-email", "commit") &&
						slices.ContainsFunc(c.Commits, func(m Commit) bool { return is(string(m.CommitterEmail)) })
				},
				"tagger-email": func(c Case) bool {
					return slices.ContainsFunc(c.Tags, func(tag Tag) bool {
						return is(string(tag.Email)) && refused(c, "tagger-email", "tag:"+tag.Name)
					})
				},
			} {
				if !slices.ContainsFunc(set.Cases, func(c Case) bool { return c.Op == op && !c.Private && has(c) }) {
					t.Errorf("%s: no case with an %s address as %s", op, name, kind)
				}
			}
		}
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}
