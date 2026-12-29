package review

import "testing"

// covers: A6
func TestCollectWithholdsCardNumber(t *testing.T) {
	t.Parallel()
	// An invented number with a right check digit, joined at run time.
	number := j("6277", "7777", "7777", "7778")
	grouped := j("6277", " 7777", " 7777", " 7778")
	r := newRepo(t)
	seen := r.commit("seen")
	r.commit("subject\n\ncard "+number, "a.txt", "before\n卡号"+grouped+"\nafter\n")
	m := r.collect(Request{From: Position{Done: seen}})
	same(t, "lines", lines(m), []string{
		"message:1:subject", "message:2:", "message:3:[withheld]",
		"a.txt:1:before", "a.txt:2:[withheld]", "a.txt:3:after",
	})
}
