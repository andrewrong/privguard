package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// covers: A1
func TestReviewKeepsValidFindingsOfBadAnswer(t *testing.T) {
	t.Parallel()
	m := newModel(t, "max_calls = 1")
	commit(t, m.repo, "b.txt", "zqflag\nzqbogus\nthree\nfour\n")
	m.says("flag", "zqflag\tother\n")
	m.says("bogus", "zqbogus")
	got := m.review()
	got.want(t, "bad answer with a good finding", 1, "b.txt@"+short(t, m.repo, "HEAD")+":1: other", "not finished")
	if done, _ := m.position(); done == m.head() {
		t.Error("a bad answer counts as read")
	}

	// Without a good finding it is not clean either.
	m = newModel(t, "max_calls = 1")
	commit(t, m.repo, "a.txt", "one\ntwo\n")
	m.says("bogus", "one")
	m.review().want(t, "bad answer alone", 4, "not finished")

	// The batch is asked about again in smaller parts.
	m = newModel(t)
	commit(t, m.repo, "b.txt", "zqbogus\ntwo\nthree\nfour\n")
	m.says("bogus", "zqbogus")
	m.review()
	whole := m.material(1)
	for call := 2; call <= m.calls(); call++ {
		if part := m.material(call); len(part) < len(whole) && strings.Contains(part, "zqbogus") {
			return
		}
	}
	t.Errorf("no smaller part with the line after %d call(s):\n%s", m.calls(), whole)
}

// unread are the numbers of the lines of text that the model never answered well
// about: a prompt that holds zqpoison was answered badly, whatever else is in it.
func (m model) unread(text string) []int {
	m.t.Helper()
	read := map[string]bool{}
	for call := 1; call <= m.calls(); call++ {
		if strings.Contains(m.material(call), "zqpoison") {
			continue
		}
		for line := range strings.Lines(m.material(call)) {
			_, rest, _ := strings.Cut(strings.TrimSuffix(line, "\n"), ": ")
			read[rest] = true
		}
	}
	var missing []int
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if !read[line] {
			missing = append(missing, i+1)
		}
	}
	return missing
}

// onlySkipped checks that out calls one part of b.txt not reviewed, that it is
// a small one around line bad of text, and that all other lines were reviewed.
func (m model) onlySkipped(out, text string, bad int) {
	m.t.Helper()
	from, to := skipped(m.t, out, "b.txt")
	if from > bad || to < bad || to-from+1 > 3 {
		m.t.Errorf("lines %d-%d are left out:\n%s", from, to, out)
	}
	var want []int
	for n := from; n <= to; n++ {
		want = append(want, n)
	}
	if got := m.unread(text); !slices.Equal(got, want) {
		m.t.Errorf("lines %v were not reviewed, reported are %v", got, want)
	}
}

// poisoned is a file of n lines; line bad holds the text the model chokes on.
func poisoned(n, bad int) string {
	var text strings.Builder
	for i := 1; i <= n; i++ {
		if i == bad {
			text.WriteString("zqpoison\n")
			continue
		}
		fmt.Fprintf(&text, "row %d\n", i)
	}
	return text.String()
}

// covers: A2
func TestReviewSkipsOnlyTheFailingPart(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"garble", "bogus"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			m := newModel(t)
			m.review().want(t, "first", 0)
			// Sixteen lines and the message: an eighth is at most three lines.
			commit(t, m.repo, "b.txt", poisoned(16, 6))
			m.says(how, "zqpoison")
			got := m.review()
			got.want(t, how, 4, "not reviewed: b.txt@"+short(t, m.repo, "HEAD")+":")
			if done, target := m.position(); done != m.head() || target != "" {
				t.Errorf("position %s, %s; HEAD is %s", done, target, m.head())
			}
			m.onlySkipped(got.out, poisoned(16, 6), 6)
		})
	}
	t.Run("one line", func(t *testing.T) {
		t.Parallel()
		m := newModel(t)
		m.says("garble", "one")
		m.review().want(t, "one line", 4, "not reviewed: a.txt@"+short(t, m.repo, "HEAD")+":1-1")
	})
	// A line the model chokes on must not take its neighbours with it.
	t.Run("context", func(t *testing.T) {
		t.Parallel()
		m := newModel(t)
		m.review().want(t, "first", 0)
		commit(t, m.repo, "b.txt", "zqpoison\n")
		m.says("garble", "zqpoison")
		m.review().want(t, "poison", 4, "b.txt@")
		commit(t, m.repo, "b.txt", "zqpoison\nrow 2\n")
		got := m.review()
		if done, _ := m.position(); done != m.head() {
			t.Errorf("position %s, HEAD is %s", done, m.head())
		}
		if strings.Contains(got.out, "not reviewed: b.txt@"+short(t, m.repo, "HEAD")) {
			t.Errorf("the new line is left out:\n%s", got.out)
		}
	})
}

// skipped are the lines of the file name that out calls not reviewed.
func skipped(t *testing.T, out, name string) (from, to int) {
	t.Helper()
	found := regexp.MustCompile(`not reviewed: `+regexp.QuoteMeta(name)+`@[0-9a-f]+:(\d+)-(\d+)`).FindAllStringSubmatch(out, -1)
	if len(found) != 1 {
		t.Fatalf("%d parts of %s are left out:\n%s", len(found), name, out)
	}
	from, _ = strconv.Atoi(found[0][1])
	to, _ = strconv.Atoi(found[0][2])
	return from, to
}

// covers: A3
func TestReviewBrokenModelSkipsNothing(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first", 0)
	done := m.head()
	commit(t, m.repo, "b.txt", poisoned(16, 6))
	m.says("answer", "zqprose from the model")
	got := m.review()
	m.failed("broken", got, done, "not finished")
	if strings.Contains(got.out, "not reviewed") {
		t.Errorf("something is left out:\n%s", got.out)
	}
	// The batch, and the material that shows the model is at fault.
	if m.calls() != 3 || strings.Contains(m.material(3), "row ") {
		t.Errorf("%d calls; the last material:\n%s", m.calls(), m.material(m.calls()))
	}
}

// covers: A4
func TestReviewMakesProgressWithOneCall(t *testing.T) {
	t.Parallel()
	m := newModel(t, "max_calls = 1")
	m.review().want(t, "first", 0)
	commit(t, m.repo, "b.txt", poisoned(16, 2))
	m.says("garble", "zqpoison")
	var got result
	for run := 1; ; run++ {
		got = m.review()
		if done, _ := m.position(); done == m.head() {
			break
		}
		if run == 20 {
			t.Fatalf("no end after %d runs:\n%s%s", run, got.out, got.err)
		}
	}
	got.want(t, "the end", 4)
	m.onlySkipped(got.out, poisoned(16, 2), 2)
}

// covers: A8
func TestReviewUnreviewedHoldsNoText(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first", 0)
	commit(t, m.repo, "b.txt", "zqpoison of the line\n")
	commit(t, m.repo, word+".txt", "zqpoison of the other\n")
	m.says("garble", "zqpoison")
	got := m.review()
	got.want(t, "review", 4)
	state := m.state()
	for _, holds := range []string{`"unreviewed"`, `"b.txt"`, `"[withheld name]"`} {
		if !strings.Contains(state, holds) {
			t.Errorf("the state lacks %s:\n%s", holds, state)
		}
	}
	for _, text := range []string{"zqpoison", "zqprose", word} {
		if strings.Contains(state+got.out+got.err, text) {
			t.Errorf("%q is repeated:\n%s%s%s", text, state, got.out, got.err)
		}
	}
}

// covers: A5
func TestReviewRepeatsUnreviewedUntilDismissed(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first", 0)
	commit(t, m.repo, "b.txt", "zqpoison a\nzqpoison b\n")
	at := "b.txt@" + short(t, m.repo, "HEAD") + ":"
	m.says("garble", "zqpoison")
	m.review().want(t, "found out", 4, "not reviewed: "+at+"1-1", "not reviewed: "+at+"2-2")
	m.says("garble", "")
	calls := m.calls()
	got := m.review()
	got.want(t, "again", 4, "not reviewed: "+at+"1-1", "not reviewed: "+at+"2-2", "running again will not change")
	if m.calls() != calls {
		t.Errorf("%d calls without new content", m.calls()-calls)
	}
	var ids []string
	for _, match := range regexp.MustCompile(`review dismiss ([0-9a-f]{8})`).FindAllStringSubmatch(got.out, -1) {
		ids = append(ids, match[1])
	}
	if len(ids) != 2 {
		t.Fatalf("IDs %q in:\n%s", ids, got.out)
	}

	// With a finding the exit code is 1, what is left out is said all the same.
	m.says("flag", "three\tother\n")
	commit(t, m.repo, "c.txt", "three\n")
	m.review().want(t, "with a finding", 1, "c.txt@", "not reviewed: "+at+"1-1")
	m.says("flag", "")
	commit(t, m.repo, "c.txt", "four\n")
	m.review().want(t, "finding gone", 4, "not reviewed: "+at+"1-1")

	m.dismiss(ids...).want(t, "dismiss", 0, ids[0])
	got = m.review()
	got.want(t, "after", 0)
	if got.out != "" {
		t.Errorf("still says:\n%s", got.out)
	}
}

// covers: A6
func TestReviewCommandCannotStart(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first", 0)
	done := m.head()
	commit(t, m.repo, "b.txt", "two\nthree\n")
	missing := filepath.Join(t.TempDir(), "no-such-program")
	write(t, m.home, "config.toml", registered(m.repo, "public", "")+"[review]\ncommand = ['"+missing+"']\n")
	state := m.state()
	got := m.review()
	m.failed("cannot start", got, done, "cannot be started", "not finished")
	// Nothing was tried again, not even with the built-in material.
	if strings.Contains(got.err, "built-in") || m.state() != state {
		t.Errorf("%s, state\n%s", got.err, m.state())
	}
}

// A state written before parts could be left out is read as it is, and nothing
// new is written while there is nothing new to say.
func TestReviewStateStaysCompatible(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "first", 1)
	id := regexp.MustCompile(`\[([0-9a-f]{8})\]`).FindStringSubmatch(m.review().out)[1]
	old := fmt.Sprintf(`{"version":1,"position":{"done":%q},"findings":[{"id":%q,"file":"a.txt","line":1,"commit":%q,"code":"other"}],"dismissed":["00000000"]}`,
		m.head(), id, m.head())
	write(t, m.home, "review/demo.json", old+"\n")
	noNewMembers := func(name string) {
		t.Helper()
		if state := m.state(); strings.Contains(state, `"split"`) || strings.Contains(state, `"unreviewed"`) {
			t.Errorf("%s: the state has new members:\n%s", name, state)
		}
	}
	m.says("flag", "")
	commit(t, m.repo, "b.txt", "two\n")
	m.review().want(t, "old state", 1, "a.txt@", id)
	noNewMembers("old state")

	// Neither is left once a part is dismissed and the splitting is over.
	m.says("garble", "zqpoison")
	commit(t, m.repo, "c.txt", "zqpoison\n")
	got := m.review()
	got.want(t, "left out", 1, "not reviewed: c.txt@")
	m.dismiss(regexp.MustCompile(`review dismiss ([0-9a-f]{8})`).FindStringSubmatch(got.out)[1]).want(t, "dismiss", 0)
	noNewMembers("dismissed")
}
