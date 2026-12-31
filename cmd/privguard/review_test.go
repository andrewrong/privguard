package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// covers: A8
func TestReviewCleanAdvances(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	got := m.review()
	got.want(t, "first review", 0)
	if got.out != "" || got.err != "" || m.calls() != 1 {
		t.Errorf("a clean review says %q, %q after %d calls", got.out, got.err, m.calls())
	}
	if done, target := m.position(); done != m.head() || target != "" {
		t.Errorf("position %s, %s; HEAD is %s", done, target, m.head())
	}
	prompt := m.got("prompt", 1)
	if !strings.Contains(prompt, "#1 file a.txt (commit "+short(t, m.repo, "HEAD")+")\n1: one\n") {
		t.Errorf("the prompt lacks the file:\n%s", prompt)
	}
	if files := m.got("files", 1); files != "[]" {
		t.Errorf("the command starts in a directory with %s", files)
	}

	commit(t, m.repo, "b.txt", "two\n")
	invoke(t, t.TempDir(), "", map[string]string{homeEnv: m.home}, "review", m.repo).want(t, "named directory", 0)
	if prompt := m.got("prompt", 2); !strings.Contains(prompt, "1: two\n") || strings.Contains(prompt, "1: one\n") {
		t.Errorf("the second prompt is not the new content:\n%s", prompt)
	}
	if done, _ := m.position(); done != m.head() {
		t.Errorf("position %s, HEAD is %s", done, m.head())
	}

	m.review("--full").want(t, "full", 0)
	if prompt := m.got("prompt", 3); !strings.Contains(prompt, "1: two\n") || !strings.Contains(prompt, "1: one\n") {
		t.Errorf("the prompt of --full is not the whole tree:\n%s", prompt)
	}
	info, err := os.Stat(filepath.Join(m.home, "review", "demo.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file: %v, %v", info, err)
	}
}

// covers: A7
func TestReviewRequiresOptIn(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	other := strings.TrimPrefix(registered(t.TempDir(), "public", ""), "version = 1\n")
	for name, c := range map[string]struct{ config, says string }{
		"not registered":           {"version = 1\n" + m.section(), "no [[repo]]"},
		"private without a word":   {registered(m.repo, "private", "") + m.section(), "review = true"},
		"private and refused":      {registered(m.repo, "private", "review = false\n") + m.section(), "review = true"},
		"public and refused":       {registered(m.repo, "public", "review = false\n") + m.section(), "review = false"},
		"no command":               {registered(m.repo, "public", ""), "command"},
		"empty command":            {registered(m.repo, "public", "") + "[review]\ncommand = []\n", "command"},
		"name shared by two repos": {registered(m.repo, "public", "") + strings.Replace(other, "demo", "Demo", 1) + m.section(), "name"},
	} {
		write(t, m.home, "config.toml", c.config)
		m.review().want(t, name, 2, c.says)
	}
	// The repository itself cannot opt in.
	write(t, m.home, "config.toml", registered(m.repo, "private", ""))
	commit(t, m.repo, "config.toml", registered(m.repo, "public", "review = true\n")+m.section())
	m.review().want(t, "config in the repository", 2)
	if m.calls() != 0 {
		t.Errorf("the command was started %d times", m.calls())
	}
	write(t, m.home, "config.toml", registered(m.repo, "public", "")+m.section())
	m.review().want(t, "public", 0)
	if m.calls() != 1 {
		t.Errorf("the command was started %d times for a public repository", m.calls())
	}
}

func TestReviewConfigIsStrict(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	for name, line := range map[string]string{
		"zero timeout":     "timeout_seconds = 0",
		"endless timeout":  "timeout_seconds = 9300000000",
		"negative bytes":   "max_prompt_bytes = -1",
		"no calls":         "max_calls = 0",
		"unknown key":      `model = "x"`,
		"tiny prompt size": "max_prompt_bytes = 10",
	} {
		key, _, _ := strings.Cut(line, " ")
		if name == "unknown key" {
			key = "unknown keys"
		}
		write(t, m.home, "config.toml", registered(m.repo, "public", "")+m.section(line))
		m.review().want(t, name, 2, key)
	}
	write(t, m.home, "config.toml", registered(m.repo, "public", "")+"[review]\ncommand = [\"\"]\n")
	m.review().want(t, "empty program", 2, "command")
	m.review("a", "b").want(t, "two directories", 2, "usage")
	if m.calls() != 0 {
		t.Errorf("the command was started %d times", m.calls())
	}
	// The other commands accept the table.
	write(t, m.home, "config.toml", registered(m.repo, "public", "")+m.section("timeout_seconds = 5", "max_prompt_bytes = 9000", "max_calls = 2"))
	checkPush(t, m.repo, m.home).want(t, "check-push", 0)
	if m.calls() != 0 {
		t.Error("check-push started the command")
	}
}

// covers: A1
func TestReviewReportsSuspicious(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "clean", 0)
	m.says("flag", "Quillfeather\tperson\n4711\taccount\nheron\tinternal\n")
	write(t, m.repo, "docs/b.txt", "one\nask Quillfeather\n")
	write(t, m.repo, "a.txt", "one\nmember 4711\n")
	git(t, m.repo, "add", "-A")
	git(t, m.repo, "commit", "-q", "-m", "work\n\nfor heron")
	got := m.review()
	got.want(t, "suspicious", 1)
	at := short(t, m.repo, "HEAD")
	lines := strings.Split(got.out, "\n")
	for i, want := range []string{
		"commit:" + at + ":3: internal: may hold an internal name [",
		"a.txt@" + at + ":2: account: may hold an account or another number that identifies someone [",
		"docs/b.txt@" + at + ":2: person: may name a person [",
	} {
		if len(lines) <= i || !strings.HasPrefix(lines[i], want) {
			t.Errorf("line %d does not start with %q:\n%s", i+1, want, got.out)
		}
	}
	if done, _ := m.position(); done != m.head() {
		t.Errorf("position %s, HEAD is %s", done, m.head())
	}

	// Another code for the same line is the same place.
	before := m.state()
	m.says("flag", "Quillfeather\tother\n")
	m.review("--full").want(t, "full", 1, "docs/b.txt@"+at+":2: person: ")
	if after := m.state(); after != before {
		t.Errorf("the state changed from\n%s\nto\n%s", before, after)
	}
}

// covers: A2
func TestReviewSkipsModelWithoutNewContent(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "one\tother\n")
	first := m.review()
	first.want(t, "first", 1, "a.txt@")
	state := m.state()
	again := m.review()
	if again != first || m.calls() != 1 {
		t.Errorf("without new content: %d calls\n%+v\nwant\n%+v", m.calls(), again, first)
	}
	if m.state() != state {
		t.Errorf("the state changed to\n%s", m.state())
	}
}

// covers: A2
func TestReviewDropsFixedFinding(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "Quillfeather\tperson\nheron\tinternal\nwren\tother\n")
	write(t, m.repo, "a.txt", "one\nask Quillfeather\n")
	write(t, m.repo, "b.txt", "a wren\n")
	write(t, m.repo, "c.txt", "a wren\n")
	write(t, m.repo, word+".txt", "a wren\n")
	write(t, m.repo, email+".txt", "ask Quillfeather\n")
	m.review().want(t, "before", 0)
	git(t, m.repo, "add", "-A")
	git(t, m.repo, "commit", "-q", "-m", "for heron")
	found := short(t, m.repo, "HEAD")
	m.review().want(t, "found", 1, "6 suspicious")

	// Gone from a.txt and from one of the files whose name is withheld; moved in
	// b.txt; in c.txt it cannot be seen any more whether the line is there.
	write(t, m.repo, "a.txt", "one\nask nobody\n")
	write(t, m.repo, word+".txt", "nothing\n")
	write(t, m.repo, "b.txt", "new\nnew\na wren\n")
	commit(t, m.repo, "c.txt", "a wren\n"+strings.Repeat("0123456\n", 1<<17))
	m.says("flag", "")
	calls := m.calls()
	got := m.review()
	got.want(t, "fixed", 1, "4 suspicious", "b.txt@"+found+":1: other", "c.txt@"+found+":1: other",
		"commit:"+found+":1: internal", "[withheld name]@"+found+":1: person")
	const gone = "no longer at HEAD; the history still holds it"
	for _, place := range []string{"a.txt@" + found + ":2: ", "[withheld name]@" + found + ":1: "} {
		if !strings.Contains(got.out, place+gone) {
			t.Errorf("no word on %s:\n%s", place, got.out)
		}
	}
	if n := strings.Count(got.out, gone); n != 2 {
		t.Errorf("%d findings are gone, want 2:\n%s", n, got.out)
	}
	if m.calls() != calls+1 {
		t.Errorf("%d calls for one new commit", m.calls()-calls)
	}
	if again := m.review(); strings.Contains(again.out, gone) {
		t.Errorf("said twice:\n%s", again.out)
	}

	// Nothing new to read, and the last line gone: clean.
	m = newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "found", 1)
	m.says("flag", "")
	commit(t, m.repo, "a.txt", "two\n")
	m.review().want(t, "fixed", 0, "a.txt@", gone)
	got = m.review()
	got.want(t, "clean", 0)
	if got.out != "" {
		t.Errorf("clean, but says %q", got.out)
	}
}

// failed checks that a review failed because of the model and left the
// position at done.
func (m model) failed(name string, got result, done string, says ...string) {
	m.t.Helper()
	got.want(m.t, name, 3, append(says, "the model")...)
	if at, target := m.position(); at != done || target != "" {
		m.t.Errorf("%s: the position moved to %s, %s", name, at, target)
	}
}

// covers: A3
func TestReviewModelFailure(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.says("flag", "one\tother\n")
	m.review().want(t, "first", 1)
	done := m.head()
	commit(t, m.repo, "b.txt", "two\n")

	m.says("exit", "3")
	m.failed("exit status", m.review(), done, "exit status 3", "a.txt@", "not finished: 2 block(s)")
	m.says("exit", "0")

	m.says("block", "yes")
	var limit time.Duration
	var out, errs bytes.Buffer
	code := run(app{dir: m.repo, stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
		getenv: func(string) string { return "" }, now: func() time.Time { return refreshedAt },
		withTimeout: func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
			limit = d
			return expired(ctx, d)
		}}, []string{"review", "--home", m.home})
	m.failed("timeout", result{code, out.String(), errs.String()}, done, "time limit")
	if limit != 300*time.Second {
		t.Errorf("the default time limit is %v", limit)
	}
	m.says("block", "")

	config := readFile(t, filepath.Join(m.home, "config.toml"))
	missing := filepath.Join(t.TempDir(), "no-such-program")
	write(t, m.home, "config.toml", registered(m.repo, "public", "")+"[review]\ncommand = ['"+missing+"']\n")
	m.failed("cannot start", m.review(), done, "cannot be started")
	write(t, m.home, "config.toml", config)

	// The failed content is given again.
	m.review().want(t, "works again", 1)
	if prompt := m.got("prompt", m.calls()); !strings.Contains(prompt, "1: two\n") {
		t.Errorf("the prompt lacks what failed before:\n%s", prompt)
	}
	if at, _ := m.position(); at != m.head() {
		t.Errorf("position %s, HEAD is %s", at, m.head())
	}
}

// One run of the command for a garbled answer, to show that it reaches the
// position and the exit status. The other forms are given to the function that
// reads the answer, in internal/review.
func TestReviewGarbledEndToEnd(t *testing.T) {
	// covers: A4
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first", 0)
	done := m.head()
	commit(t, m.repo, "b.txt", "two\n") // block 1 is the message, block 2 the file
	const name = "unknown code"
	m.says("answer", `{"findings":[{"block":2,"line":1,"code":"zqsecret"}]}`)
	got := m.review()
	m.failed(name, got, done, "not finished")
	if strings.Contains(got.out, "b.txt") || strings.Contains(got.out+got.err, "zqsecret") {
		t.Errorf("%s: the bad answer is used:\n%s%s", name, got.out, got.err)
	}
	// What is valid in a bad answer is kept, the position stays all the same.
	m.says("answer", `{"findings":[{"block":2,"line":1,"code":"other"},{"block":2,"line":9,"code":"other"}]}`)
	m.failed("one good, a bad", m.review(), done, "not finished", "b.txt@")
	m.says("answer", `{"findings":[{"block":2,"line":1,"code":"other","reason":"zqsecret"}],"note":"zqsecret"}`)
	if got := m.review(); got.code != 1 || strings.Contains(got.out+got.err, "zqsecret") {
		t.Errorf("more members than asked for: %+v", got)
	}
}

// covers: A4
func TestReviewStopsAtLimitAndResumes(t *testing.T) {
	t.Parallel()
	// One block of the material fits into a call.
	m := newModel(t, "max_prompt_bytes = 9026", "max_calls = 2")
	filler := strings.Repeat("long ", 1000)
	for _, name := range []string{"b", "c", "d", "e"} {
		write(t, m.repo, name+".txt", name+" "+filler+"\n")
	}
	commit(t, m.repo, "a.txt", "a "+filler+"\n")
	m.says("flag", "c long\tother\n")
	got := m.review()
	got.want(t, "first", 4, "not finished: 3 block(s)")
	if _, target := m.position(); target != m.head() || m.calls() != 2 {
		t.Errorf("reading %s after %d calls", target, m.calls())
	}

	commit(t, m.repo, "z.txt", "later\n")
	got = m.review()
	got.want(t, "found and not finished", 1, "not finished: 1 block(s)", "c.txt@", "later commits")

	// A failure where the limit is near: the calls before it count.
	m.says("fail-from", "6")
	got = m.review()
	got.want(t, "failure", 3, "c.txt@", "not finished: 2 block(s)")
	m.says("fail-from", "")
	got = m.review()
	got.want(t, "rest", 1, "c.txt@")
	if strings.Contains(got.out, "not finished") {
		t.Errorf("everything is read, but it says:\n%s", got.out)
	}
	if done, _ := m.position(); done != m.head() {
		t.Errorf("position %s, HEAD is %s", done, m.head())
	}
	var order []string
	for call := 1; call <= m.calls(); call++ {
		_, material, _ := strings.Cut(m.got("prompt", call), "MATERIAL\n")
		if len(m.got("prompt", call)) > 9026 {
			t.Errorf("prompt %d has %d bytes", call, len(m.got("prompt", call)))
		}
		if strings.Contains(material, "invented garden") {
			continue // the built-in material
		}
		for line := range strings.Lines(material) {
			if name, ok := strings.CutPrefix(line, "1: "); ok {
				order = append(order, strings.Fields(name)[0])
			}
		}
	}
	if got := strings.Join(order, " "); got != "a b c d e work later work later" {
		t.Errorf("given in the order %q", got)
	}
}

// covers: A4
func TestReviewStopsAtLimitAndResumesWithUnreadFiles(t *testing.T) {
	t.Parallel()
	m := newModel(t, "max_prompt_bytes = 9026", "max_calls = 1")
	m.review().want(t, "first", 0)
	write(t, m.repo, "big.txt", strings.Repeat("0123456\n", 1<<17+1))
	write(t, m.repo, "wide.txt", "one\n"+strings.Repeat("x", 9000)+"\n")
	write(t, m.repo, "c.bin", "\x00\x01")
	commit(t, m.repo, "d.bin", "\x00\x02")
	got := m.review()
	got.want(t, "passed over", 4, "not finished: big.txt is too large to read",
		"not finished: wide.txt@"+short(t, m.repo, "HEAD")+":2 is too long for one call", "2 binary file(s) not read")
	if done, _ := m.position(); done != m.head() {
		t.Errorf("position %s, HEAD is %s", done, m.head())
	}
	m.review().want(t, "nothing new", 0)

	commit(t, m.repo, "e.bin", "\x00")
	got = m.review()
	got.want(t, "binary only", 0, "1 binary file(s) not read")
	if strings.Contains(got.out, "not finished") {
		t.Errorf("a binary file counts as not finished:\n%s", got.out)
	}
}

// An answer of nothing, a blank one and one in a code fence say nothing about the
// material: the whole command must not take any of them for a review without
// findings. Each is run once; the other forms are given to the function that reads the answer.
func wholeCommandRefuses(t *testing.T, setting, text string) {
	t.Helper()
	m := newModel(t)
	m.review().want(t, "first", 0)
	done := m.head()
	commit(t, m.repo, "b.txt", "two\n")
	m.says(setting, text)
	m.failed("the bad answer", m.review(), done, "not finished")
}

// covers: A1
func TestReviewEmptyAnswerWholeCommand(t *testing.T) {
	t.Parallel()
	wholeCommandRefuses(t, "silent", "yes")
}

// covers: A1
func TestReviewBlankAnswerWholeCommand(t *testing.T) {
	t.Parallel()
	wholeCommandRefuses(t, "answer", " ")
}

// covers: A2
func TestReviewFencedAnswerWholeCommand(t *testing.T) {
	t.Parallel()
	wholeCommandRefuses(t, "answer", "```json\n{\"findings\":[]}\n```")
}
