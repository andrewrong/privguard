package main

import (
	"strings"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

// What review says of a file of fake data is what fake.Check says of it.
func TestReviewUsesFakeCheck(t *testing.T) {
	// covers: A8
	t.Parallel()
	files := map[string]struct {
		data string
		keep []string
	}{
		"kept-word":   {`{"status":"open","n":500}`, []string{"status"}},
		"kept-number": {`{"status":471}`, []string{"status"}},
		"kept-text":   {`{"status":"two words"}`, []string{"status"}},
		"kept-key":    {`{"status":{"z4821":true}}`, []string{"status"}},
		"near-miss":   {`{"accountId":"FAKE-12345678"}`, nil},
		"short":       {`{"n":12}`, nil},
		"zero":        {`{"n":0,"m":"0.00"}`, nil},
		"gone-name":   {`{"n":500}`, []string{"status"}},
	}
	m := newModel(t)
	for name, f := range files {
		m.forge(name+".fake.json", f.data+"\n", f.keep...)
	}
	m.commitAll()
	m.review().want(t, "review", 0)
	verified := 0
	for name, f := range files {
		ok := fake.Check([]byte(f.data+"\n"), fake.Options{Keep: f.keep}) == nil
		if ok {
			verified++
		}
		if got := m.heading(1, name+".fake.json"); strings.Contains(got, verifiedMark) != ok {
			t.Errorf("%s: Check passes: %v, but the heading is %s", name, ok, got)
		}
	}
	if verified != 2 {
		t.Errorf("Check passes %d files, want 2", verified)
	}
}
