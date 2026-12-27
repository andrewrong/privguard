package review

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// stored is p after it was written to a file and read back.
func stored(t *testing.T, p Position) Position {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var out Position
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// contents are the lines a batch gives and passes over, each with its block.
func contents(b Batch) []string {
	var out []string
	block := ""
	for _, l := range strings.Split(strings.TrimSuffix(b.Text, "\n"), "\n") {
		if strings.HasPrefix(l, "#") {
			block, _, _ = strings.Cut(l, " ")
			continue
		}
		if l != "" {
			out = append(out, block+" "+l)
		}
	}
	for _, p := range b.Unread {
		out = append(out, fmt.Sprintf("#%d %d unread", p.Block, p.Line))
	}
	return out
}

func readable(t *testing.T) (r repo, seen, head string) {
	t.Helper()
	r = newRepo(t)
	seen = r.commit("seen", "a.txt", "one\ntwo\n")
	r.commit("second\n\nbody", "a.txt", "one\nTWO\nthree\n\nfive\n", "b.txt", "x\n"+strings.Repeat("long ", 30)+"\ny\n")
	return r, seen, r.commit("third", "c.txt", "p\nq zqmarmot\nr\n")
}

// covers: A6
func TestResumeFromCursor(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{60, 75, 120, 400} {
		for _, whole := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d bytes, whole tree %t", limit, whole), func(t *testing.T) {
				r, seen, head := readable(t)
				req := Request{From: Position{Done: seen}, Full: whole, Terms: []string{"zqmarmot"}}
				var want, got []string
				for _, b := range r.batches(r.collect(req), limit) {
					want = append(want, contents(b)...)
				}
				if len(want) < 10 {
					t.Fatalf("only %d lines in one go", len(want))
				}
				for round := 0; req.From.Done != head; round++ {
					if round > len(want) {
						t.Fatalf("no end; at %+v", req.From)
					}
					b := r.batches(r.collect(req), limit)[0]
					got = append(got, contents(b)...)
					req.From, req.Full = stored(t, b.Next), false
					// What is committed meanwhile waits for the next reading.
					if round == 0 {
						r.commit("meanwhile", "a.txt", "new\n")
					}
				}
				slices.Sort(want)
				slices.Sort(got)
				same(t, "read in parts", got, want)

				next := lines(r.collect(req))
				if len(next) == 0 || next[0] != "message:1:meanwhile" || !slices.Contains(next, "a.txt:1:new") {
					t.Errorf("next reading: %q", next)
				}
			})
		}
	}
}

// A position whose commits are gone cannot be continued: the reading starts over.
func TestResumeFromCursorOfRewrittenHistory(t *testing.T) {
	t.Parallel()
	r, seen, head := readable(t)
	gone := strings.Repeat("1", 40)
	for name, c := range map[string]struct{ from, like Position }{
		"the target is gone":      {Position{Done: seen, Target: gone, Block: 2, Line: 1}, Position{Done: seen}},
		"the start is gone":       {Position{Done: gone, Target: head, Block: 2, Line: 1}, Position{}},
		"the only target is gone": {Position{Target: gone, Block: 1}, Position{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, want := r.batches(r.collect(Request{From: c.from}), 400), r.batches(r.collect(Request{From: c.like}), 400)
			if len(got) == 0 || got[0].Text != want[0].Text || got[0].Next != want[0].Next {
				t.Errorf("got %+v\nwant %+v", got, want)
			}
		})
	}
}

// covers: A6
func TestResumeFromCursorOutsideTheMaterial(t *testing.T) {
	t.Parallel()
	r, seen, head := readable(t)
	for _, p := range []Position{{Block: -1}, {Line: -1}, {Block: 99}, {Line: 99}} {
		p.Done, p.Target = seen, head
		if _, err := Collect(context.Background(), Request{Dir: r.dir, From: p}); err == nil {
			t.Errorf("%+v is accepted", p)
		}
	}
}
