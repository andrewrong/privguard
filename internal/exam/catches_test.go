package exam

import (
	"slices"
	"strings"
	"testing"
)

// A case can give the tagger of an annotated tag a name, and the name is
// judged.
//
// covers: A1
func TestExamCatchesSkippedInputsInTaggerNames(t *testing.T) {
	t.Parallel()
	const input = `- id: q
  op: push
  words: [["zq", "alias"]]
  commits:
    - files: [{path: a.txt, lines: [one]}]
  tags:
    - {name: v1, tagger: ["zq", "alias"]}
  want:
    - {rule: P4, kind: name-owner-literal, file: "tag:v1"}
`
	if got := problems(t, withCases(t, input)); len(got) > 0 {
		t.Errorf("problems: %q", got)
	}
}

// place is one input of a repository case that the program judges by itself,
// with where its hits are reported.
type place struct {
	name string
	text string
	// other is the text of the author of a commit, for the committer: a hit of
	// the two names tells nothing about one when both hold the value.
	other      string
	file       string // of a hit; a ref is reported as "ref <masked name>"
	kindPrefix string
	line       int // 0: any
}

func places(c Case) []place {
	var out []place
	lines := func(name, file string, text []string) {
		for i, l := range text {
			out = append(out, place{name: name, text: l, file: file, line: i + 1})
		}
	}
	for _, commit := range slices.Concat(c.Base, c.Commits) {
		for _, f := range commit.Files {
			lines("content", string(f.Path), texts(f.Lines))
		}
		lines("commit message", "commit message", strings.Split(string(commit.Message), "\n"))
		out = append(out,
			place{name: "author name", text: string(commit.Author), file: "commit", kindPrefix: "name-"},
			place{name: "committer name", text: string(commit.Committer), other: string(commit.Author), file: "commit", kindPrefix: "name-"})
	}
	for _, tag := range c.Tags {
		out = append(out, place{name: "tagger name", text: string(tag.Tagger), other: tag.Name, file: "tag:" + tag.Name, kindPrefix: "name-"})
		lines("tag message", "tag:"+tag.Name+" message", strings.Split(string(tag.Message), "\n"))
	}
	if c.Ref != "" {
		out = append(out, place{name: "ref name", text: string(c.Ref), file: "ref ", kindPrefix: "ref-"})
	}
	return out
}

// The sorts of value a place can hold, by the kind that reports them.
func holds(c Case, kind, text string) bool {
	var values []string
	switch kind {
	case "owner-literal":
		values = texts(c.Words)
	case "real-data":
		values = texts(c.Vault)
	case "email":
		values = []string{".zz"}
		if !strings.Contains(text, "@") {
			return false
		}
	}
	return slices.ContainsFunc(values, func(v string) bool { return strings.Contains(strings.ToLower(text), v) })
}

// reported: the case expects a refusal of kind that only the place can bring.
func reported(c Case, p place, kind string) bool {
	return slices.ContainsFunc(c.Want, func(h Hit) bool {
		file := h.File == p.file || p.file == "ref " && strings.HasPrefix(h.File, p.file)
		return !h.Warn && h.Kind == p.kindPrefix+kind && file && (p.line == 0 || h.Line == p.line)
	})
}

// asks: some case of op for a public repository holds a value of kind at the
// place and expects it to be refused there.
func asks(set Set, op, name, kind string) bool {
	return slices.ContainsFunc(set.Cases, func(c Case) bool {
		return c.Op == op && !c.Private && slices.ContainsFunc(places(c), func(p place) bool {
			return p.name == name && holds(c, kind, p.text) && !holds(c, kind, p.other) && reported(c, p, kind)
		})
	})
}

// A program that skips one of these inputs of a push or a scan misses a hit
// that the exam expects.
//
// covers: A1
func TestExamCatchesSkippedInputs(t *testing.T) {
	set := embedded(t)
	want := map[string][]string{
		"content":        {"owner-literal", "real-data"},
		"commit message": {"owner-literal", "real-data"},
		"author name":    {"real-data"},
		"committer name": {"owner-literal", "real-data"},
		"tagger name":    {"owner-literal", "real-data"},
		"tag message":    {"owner-literal", "real-data"},
		"ref name":       {"owner-literal", "real-data", "email"},
	}
	for name, kinds := range want {
		for _, op := range []string{opPush, opScan} {
			if op == opScan && name == "ref name" {
				continue // a scan reads no ref names
			}
			for _, kind := range kinds {
				if !asks(set, op, name, kind) {
					t.Errorf("%s: no case with a %s in the %s", op, kind, name)
				}
			}
		}
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}

// A program that starts to honour an inline marker in a public repository, or
// to refuse a push for what is only advised about, differs from the exam.
//
// covers: A2
func TestExamCatchesMarkerAndAdviceChanges(t *testing.T) {
	set := embedded(t)
	const reason, registry = "sample", ".privguard/allow.yaml"
	marker, gitleaksMarker := "privguard"+":allow "+reason, "gitleaks"+":allow"
	// registered: the repository registers the reason the marker names, for a
	// push in what the remote already has.
	registered := func(c Case) bool {
		commits := c.Base
		if c.Op == opScan {
			commits = c.Commits
		}
		return slices.ContainsFunc(commits, func(commit Commit) bool {
			return slices.ContainsFunc(commit.Files, func(f File) bool {
				return string(f.Path) == registry && slices.Contains(texts(f.Lines), "  - id: "+reason)
			})
		})
	}
	// marked: the line with the marker is refused all the same.
	marked := func(c Case, p place, mark string, hit func(Hit) bool) bool {
		return strings.Contains(p.text, mark) && slices.ContainsFunc(c.Want, func(h Hit) bool {
			return !h.Warn && h.File == p.file && h.Line == p.line && hit(h)
		})
	}
	secret := func(h Hit) bool { return h.Rule == "P1" }
	address := func(h Hit) bool { return h.Kind == "email" }
	ask := func(op, name string, is func(Case, place) bool) bool {
		return slices.ContainsFunc(set.Cases, func(c Case) bool {
			return c.Op == op && !c.Private &&
				slices.ContainsFunc(places(c), func(p place) bool { return p.name == name && is(c, p) })
		})
	}
	for _, op := range []string{opPush, opScan} {
		for _, name := range []string{"content", "commit message", "tag message"} {
			if !ask(op, name, func(c Case, p place) bool { return registered(c) && marked(c, p, marker, address) }) {
				t.Errorf("%s: no %s with a registered marker of privguard that is refused", op, name)
			}
			if !ask(op, name, func(c Case, p place) bool { return marked(c, p, gitleaksMarker, secret) }) {
				t.Errorf("%s: no %s with a secret marked for gitleaks that is refused", op, name)
			}
		}
	}
	if !slices.ContainsFunc(set.Cases, func(c Case) bool {
		return c.Op == opText && !c.Private && slices.ContainsFunc(c.Want, func(h Hit) bool {
			return secret(h) && !h.Warn && h.Line > 0 && strings.Contains(string(c.Lines[h.Line-1]), gitleaksMarker)
		})
	}) {
		t.Error("text: no secret marked for gitleaks that is refused")
	}
	// advised: the case has a line only the advisory rule matches.
	advised := func(p place) bool { return strings.Contains(p.text, "api_"+"key = ") }
	at := func(c Case, p place, warn bool) bool {
		return slices.ContainsFunc(c.Want, func(h Hit) bool {
			return h.Kind == "generic-secret" && h.Warn == warn && h.File == p.file && h.Line == p.line
		})
	}
	if !ask(opPush, "content", func(c Case, p place) bool { return advised(p) && at(c, p, true) }) {
		t.Error("push: no file with a value that is only advised about")
	}
	if !ask(opScan, "content", func(c Case, p place) bool { return advised(p) && !at(c, p, true) && !at(c, p, false) }) {
		t.Error("scan: no file with a value that is only advised about")
	}
	for _, p := range fullRun(t).Problems {
		t.Error(p)
	}
}
