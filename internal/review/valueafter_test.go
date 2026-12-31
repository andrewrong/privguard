package review

import "testing"

// covers: A3
func TestReviewMasksValueAfterEscape(t *testing.T) {
	t.Parallel()
	private := j("10.", "20.", "30.", "40")
	r := newRepo(t)
	seen := r.commit("seen")
	r.commit("subject", "a.txt", "before\n"+
		`say \nzqmarmot now`+"\n"+
		"q=%20zqmarmot\n"+
		`host:\t`+private+"\n"+
		"h=%2F"+private+"\n"+
		"after\n")
	m := r.collect(Request{From: Position{Done: seen}, Terms: []string{"zqmarmot"}})
	same(t, "lines", lines(m), []string{"message:1:subject", "a.txt:1:before", "a.txt:2:[withheld]",
		"a.txt:3:[withheld]", "a.txt:4:[withheld]", "a.txt:5:[withheld]", "a.txt:6:after"})
}
