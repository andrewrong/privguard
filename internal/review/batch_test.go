package review

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
)

func (r repo) batches(m *Material, maxBytes int) []Batch {
	r.t.Helper()
	out, err := m.Batches(maxBytes)
	if err != nil {
		r.t.Fatal(err)
	}
	return out
}

// covers: A5
func TestBatchesRespectLimit(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	seen := r.commit("seen")
	long := strings.Repeat("long ", 60)
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("line %d", i))
	}
	head := r.commit("subject",
		"a.txt", strings.Join(many, "\n")+"\n",
		"b.txt", "first\n"+long+"\nlast\n",
		"c.bin", "\x00\x01",
		"d.txt", strings.Repeat("0123456\n", privguard.MaxFileBytes/8)+"\n",
		"e.txt", strings.Repeat("x", privguard.MaxFileBytes+1),
		"f.txt", long)
	m := r.collect(Request{From: Position{Done: seen}})
	same(t, "binary", m.Binary, []string{"c.bin"})
	same(t, "too large", m.TooLarge, []string{"d.txt", "e.txt"})

	const limit = 200
	batches := r.batches(m, limit)
	if len(batches) < 3 {
		t.Fatalf("%d batches", len(batches))
	}
	var text []string
	var unread []Place
	for i, b := range batches {
		if len(b.Text) > limit || b.Text == "" {
			t.Errorf("batch %d has %d bytes", i, len(b.Text))
		}
		if !strings.HasPrefix(b.Text, "#") || !strings.HasSuffix(b.Text, "\n") {
			t.Errorf("batch %d: %q", i, b.Text)
		}
		for _, l := range strings.Split(strings.TrimSuffix(b.Text, "\n"), "\n") {
			if !strings.HasPrefix(l, "#") {
				text = append(text, l)
			}
		}
		unread = append(unread, b.Unread...)
	}
	want := []string{"1: subject"}
	for i, l := range many {
		want = append(want, fmt.Sprintf("%d: %s", i+1, l))
	}
	same(t, "text", text, append(want, "1: first", "3: last"))
	if places := []Place{{3, head, "b.txt", 2}, {4, head, "f.txt", 1}}; !slices.Equal(unread, places) {
		t.Errorf("unread: %+v", unread)
	}
	if last := batches[len(batches)-1].Next; last != m.End {
		t.Errorf("last batch ends at %+v, the material at %+v", last, m.End)
	}

	short := head[:8]
	all := r.batches(m, 1<<20)
	if len(all) != 1 || len(all[0].Unread) != 0 {
		t.Fatalf("%d batches", len(all))
	}
	start := "#1 commit message (commit " + short + ")\n1: subject\n#2 file a.txt (commit " + short + ")\n1: line 0\n"
	if !strings.HasPrefix(all[0].Text, start) {
		t.Errorf("text starts with %q, want %q", all[0].Text[:len(start)], start)
	}
	exact := r.batches(m, len(all[0].Text))
	if len(exact) != 1 || exact[0].Text != all[0].Text {
		t.Errorf("a limit of exactly the size gives %d batches", len(exact))
	}
	if got := r.batches(m, len(all[0].Text)-1); len(got) != 2 {
		t.Errorf("one byte less gives %d batches", len(got))
	}
}

// covers: A5
func TestBatchesRespectLimitWithoutText(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	head := r.commit("seen", "a.txt", strings.Repeat("x", 100), "b.txt", strings.Repeat("y", 100))
	m := r.collect(Request{})
	got := r.batches(m, 60)
	if len(got) != 1 || got[0].Text != "" || got[0].Next != m.End ||
		!slices.Equal(got[0].Unread, []Place{{1, head, "a.txt", 1}, {2, head, "b.txt", 1}}) {
		t.Errorf("batches: %+v", got)
	}
	if got := r.batches(r.collect(Request{From: m.End}), 60); len(got) != 0 {
		t.Errorf("nothing new gives %+v", got)
	}
	for _, limit := range []int{0, -1} {
		if _, err := m.Batches(limit); err == nil {
			t.Errorf("limit %d is accepted", limit)
		}
	}
}

// covers: A5
func TestBatchesRespectLimitQuotesNames(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.commit("seen", "a\n#9 file b.txt", "x\n")
	batches := r.batches(r.collect(Request{}), 200)
	if len(batches) != 1 {
		t.Fatalf("%d batches", len(batches))
	}
	text := batches[0].Text
	if !strings.HasPrefix(text, `#1 file "a\n#9 file b.txt" (commit `) || strings.Count(text, "\n") != 2 {
		t.Errorf("text: %q", text)
	}
}

// covers: A5
func TestBatchesRespectLimitNamesFilesOnce(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	seen := r.commit("seen")
	r.commit("one", "zqmarmot.bin", "\x00", "zqmarmot-2.bin", "\x00", "a.bin", "\x00")
	r.commit("two", "zqmarmot.bin", "\x00\x01", "a.bin", "\x00\x01")
	m := r.collect(Request{From: Position{Done: seen}, Terms: []string{"zqmarmot"}})
	same(t, "binary", m.Binary, []string{"a.bin", WithheldName, WithheldName})
}
