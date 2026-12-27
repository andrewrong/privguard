package review

import (
	"slices"
	"strings"
	"testing"
)

// covers: A2
func TestCollectFullTree(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	first := r.commit("first", "b.txt", "old\n", "gone.txt", "gone\n")
	r.git("rm", "-q", "gone.txt")
	head := r.commit("second", "b.txt", "one\n\nthree", "a/z.go", "package z\n", "a.txt", "x\n", "empty.txt", "")
	r.write("b.txt", "not committed\n")
	want := []string{"a.txt:1:x", "a/z.go:1:package z", "b.txt:1:one", "b.txt:2:", "b.txt:3:three"}
	for name, req := range map[string]Request{
		"no record":           {},
		"the commit is gone":  {From: Position{Done: strings.Repeat("1", 40)}},
		"asked for":           {From: Position{Done: first}, Full: true},
		"asked for, all read": {From: Position{Done: head}, Full: true},
	} {
		t.Run(name, func(t *testing.T) {
			m := r.collect(req)
			same(t, "lines", lines(m), want)
			for i, b := range m.Blocks {
				if b.Number != i+1 || b.Commit != head {
					t.Errorf("block %d has number %d, commit %s", i+1, b.Number, b.Commit)
				}
			}
			if m.End != (Position{Done: head}) {
				t.Errorf("end: %+v", m.End)
			}
		})
	}
}

// covers: A1
func TestCollectOnlyNewContent(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	seen := r.commit("seen", "a.txt", "one\ntwo\nthree\n", "b.txt", "kept\n")
	second := r.commit("second\n\nwith a body", "a.txt", "one\nTWO\nthree\nfour\n", "a b/ü.txt", "new\n")
	third := r.commit("third", "a.txt", "one\nTWO\nfour\nfive\n")
	r.git("rm", "-q", "b.txt")
	head := r.commit("fourth")
	r.write("a.txt", "not committed\n")

	m := r.collect(Request{From: Position{Done: seen}})
	same(t, "lines", lines(m), []string{
		"message:1:second", "message:2:", "message:3:with a body", "a b/ü.txt:1:new", "a.txt:2:TWO", "a.txt:4:four",
		"message:1:third", "a.txt:4:five",
		"message:1:fourth",
	})
	var commits []string
	for _, b := range m.Blocks {
		commits = append(commits, b.Commit)
	}
	same(t, "commits", commits, []string{second, second, second, third, third, head})

	m = r.collect(Request{From: Position{Done: head}})
	same(t, "lines when all is read", lines(m), nil)
	if m.End != (Position{Done: head}) {
		t.Errorf("end: %+v", m.End)
	}
}

// covers: A1
func TestCollectOnlyNewContentOfMerge(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	seen := r.commit("base", "a.txt", "one\n")
	r.git("checkout", "-q", "-b", "side")
	r.commit("side", "a.txt", "side\n", "side.txt", "s\n")
	r.git("checkout", "-q", "main")
	r.commit("main", "a.txt", "main\n")
	if out, err := r.run("merge", "--no-commit", "side"); err == nil || !strings.Contains(out, "CONFLICT") {
		t.Fatalf("expected a merge conflict (%v):\n%s", err, out)
	}
	r.commit("merge", "a.txt", "main\nside\nresolved\n")

	got := lines(r.collect(Request{From: Position{Done: seen}}))
	// Neither side commit is older than the other; the merge comes last.
	if len(got) != 7 {
		t.Fatalf("lines: %q", got)
	}
	same(t, "merge", got[5:], []string{"message:1:merge", "a.txt:3:resolved"})
	before := got[:5]
	slices.Sort(before)
	same(t, "both sides", before, []string{"a.txt:1:main", "a.txt:1:side", "message:1:main", "message:1:side", "side.txt:1:s"})
}
