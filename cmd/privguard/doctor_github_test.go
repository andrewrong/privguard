package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// hub stands in for GitHub. It answers by the path of a request and remembers
// every request; one for a path it has no answer for fails the test.
type hub struct {
	t       *testing.T
	answers map[string]answer
	seen    []*http.Request
}

type answer func(*http.Request) (*http.Response, error)

func newHub(t *testing.T) *hub { return &hub{t: t, answers: map[string]answer{}} }

func (h *hub) RoundTrip(req *http.Request) (*http.Response, error) {
	h.seen = append(h.seen, req)
	a, ok := h.answers[strings.ToLower(req.URL.Path)] // as GitHub does
	if !ok {
		h.t.Errorf("unexpected request for %s", req.URL.Redacted())
		a = status(http.StatusTeapot, "")
	}
	return a(req)
}

// answer sets what is said about the repository name, "owner/repo".
func (h *hub) answer(name string, a answer) { h.answers["/repos/"+name] = a }

// asked are the paths of the requests, in their order.
func (h *hub) asked() []string {
	var out []string
	for _, r := range h.seen {
		out = append(out, r.URL.Path)
	}
	return out
}

// status answers with a code, a body and the headers given as pairs.
func status(code int, body string, header ...string) answer {
	return func(req *http.Request) (*http.Response, error) {
		h := http.Header{}
		for i := 0; i+1 < len(header); i += 2 {
			h.Set(header[i], header[i+1])
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	}
}

// captured answers as GitHub did: the response of testdata with this status
// code. The file holds several, separated by a line that starts with "---".
func captured(t *testing.T, code int) answer {
	t.Helper()
	raw, err := os.ReadFile("testdata/github-repos-api.txt")
	if err != nil {
		t.Fatal(err)
	}
	var responses []string
	for _, l := range strings.SplitAfter(string(raw), "\n") {
		switch {
		case strings.HasPrefix(l, "HTTP/2 "):
			responses = append(responses, strings.Replace(l, "HTTP/2 ", "HTTP/2.0 ", 1))
		case !strings.HasPrefix(l, "---") && len(responses) > 0:
			responses[len(responses)-1] += l
		}
	}
	for _, text := range responses {
		res, err := http.ReadResponse(bufio.NewReader(strings.NewReader(text)), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != code {
			continue
		}
		return func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: code, Header: res.Header.Clone(),
				Body: io.NopCloser(strings.NewReader(string(body))), Request: req}, nil
		}
	}
	t.Fatalf("testdata has no response with status %d", code)
	return nil
}

// onGitHub makes a repository under src with a remote on github.com for
// owner/name, registered with visibility unless that is empty.
func (c *checkup) onGitHub(name, visibility string) string {
	c.t.Helper()
	dir := c.project(name)
	c.git(dir, "remote", "add", "hub", "https://github.com/demo-owner/"+name+".git")
	if visibility != "" {
		c.registrations += entry(name, dir, visibility)
		c.config(c.registrations)
	}
	return dir
}

func TestDoctorPrivateRepositoryIsPublic(t *testing.T) {
	// covers: A1
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.onGitHub("notes", "private")
	write(t, c.home, "words/notes.txt", "") // else a hint
	c.github.answer("demo-owner/notes", captured(t, 200))

	r := c.doctor()
	r.want(t, "a private repository that can be seen", 1, "1 problem, 0 unknown")
	r.wantLine(t, "root 1: notes", "problem:", "demo-owner/notes", "outsiders can see it", "private")

	c.config(entry("notes", c.src+"/notes", "public"))
	r = c.doctor()
	r.want(t, "a public repository that can be seen", 0, "0 problems, 0 unknown, 0 hints")
	r.wantLine(t, "root 1: notes", "ok:", "demo-owner/notes", "outsiders can see it", "public")
}

func TestDoctorNotFoundMeaning(t *testing.T) {
	// covers: A2
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.onGitHub("closed", "private")
	c.onGitHub("open", "public")
	c.onGitHub("stray", "")
	for _, name := range []string{"closed", "open", "stray"} {
		c.github.answer("demo-owner/"+name, captured(t, 404))
	}

	r := c.doctor()
	r.want(t, "nothing that outsiders can see", 0, "0 problems, 0 unknown")
	r.wantLine(t, "root 1: closed", "ok:", "demo-owner/closed", "outsiders cannot see it", "404", "as registered private")
	r.wantNone(t, "root 1: closed", "it is private")
	r.wantLine(t, "root 1: open", "hint:", "demo-owner/open", "outsiders cannot see it, or it does not exist")
	r.wantLine(t, "root 1: stray", "hint:", "demo-owner/stray", "outsiders cannot see it, or it does not exist")
}

// unclear is an answer that does not say whether outsiders see a repository.
type unclear struct {
	answer answer
	reason string
	late   bool // the limit of the request is over before it is made
}

func unclearAnswers() map[string]unclear {
	refused := func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused to " + word) }
	// late answers in time only a request whose limit is not over.
	late := func(req *http.Request) (*http.Response, error) {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		return status(200, `{"private":false}`)(req)
	}
	return map[string]unclear{
		"network failure":            {answer: refused, reason: "the request failed"},
		"timeout":                    {answer: late, reason: "the request failed or timed out", late: true},
		"server error":               {answer: status(500, ""), reason: "status 500"},
		"forbidden, no limit":        {answer: status(403, "", "X-Ratelimit-Remaining", "12"), reason: "status 403"},
		"too many, no limit":         {answer: status(429, ""), reason: "status 429"},
		"moved and not followed":     {answer: status(302, ""), reason: "status 302"},
		"not JSON":                   {answer: status(200, "<html>"), reason: "cannot be read"},
		"no private field":           {answer: status(200, `{"id":990000001}`), reason: "cannot be read"},
		"private, yet shown":         {answer: status(200, `{"private":true}`), reason: "cannot be read"},
		"more than one JSON value":   {answer: status(200, `{"private":false}<html>`), reason: "cannot be read"},
		"private is not true or not": {answer: status(200, `{"private":"no"}`), reason: "cannot be read"},
	}
}

// longPast is a limit of a request that is over before it is made.
func longPast(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
	return context.WithDeadline(ctx, refreshedAt)
}

func limitedAnswers() map[string]answer {
	return map[string]answer{
		"403, nothing left": status(403, "", "X-Ratelimit-Remaining", "0"),
		"429, nothing left": status(429, "", "X-Ratelimit-Remaining", "0"),
		"403, retry after":  status(403, "", "Retry-After", "60", "X-Ratelimit-Remaining", "9"),
		"429, retry after":  status(429, "", "Retry-After", "60"),
	}
}

// told is a repository demo-owner/name, registered with visibility unless that
// is empty.
type told struct{ name, visibility string }

// conclude asks h about the repositories, in their order, and judges and prints
// what it says as doctor does, without a repository on disk.
func conclude(h *hub, timeout func(context.Context, time.Duration) (context.Context, context.CancelFunc), repos ...told) result {
	var printed, errs strings.Builder
	e := examination{app: app{transport: h, withTimeout: timeout, stderr: &errs}}
	var names []string
	for _, r := range repos {
		names = append(names, "demo-owner/"+r.name)
	}
	found := e.ask(context.Background(), names)
	d := &diagnosis{mask: func(s string) string { return s }} // nothing is hidden from the test
	for i, r := range repos {
		var entries []repoConfig
		if r.visibility != "" {
			entries = []repoConfig{{Visibility: r.visibility}}
		}
		s := section{title: "root 1: " + r.name}
		s.judge(names[i], entries, found[key(names[i])])
		d.sections = append(d.sections, s)
	}
	d.print(&printed)
	return result{d.code(), printed.String(), errs.String()}
}

// wantUnclear is what is said when both repositories got the answer tc.
func wantUnclear(t *testing.T, r result, name string, tc unclear) {
	t.Helper()
	r.want(t, name, 4, "0 problems, 1 unknown")
	r.wantLine(t, "root 1: notes", "unknown:", "demo-owner/notes", "not checked", tc.reason)
	r.wantLine(t, "root 1: stray", "hint:", "demo-owner/stray", "not checked", tc.reason)
	if strings.Contains(r.out+r.err, word) {
		t.Errorf("the error of the transport is printed:\n%s%s", r.out, r.err)
	}
}

func TestVisibilityAnswerCases(t *testing.T) {
	// covers: A1
	t.Parallel()
	for name, tc := range unclearAnswers() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			h.answer("demo-owner/notes", tc.answer)
			h.answer("demo-owner/stray", tc.answer)
			timeout := noDeadline
			if tc.late {
				timeout = longPast
			}
			r := conclude(h, timeout, told{"notes", private}, told{"stray", ""})
			wantUnclear(t, r, name, tc)
		})
	}
}

// limitAfterOne makes h answer a, and limit the rate at b. The last request that
// was allowed is answered like any other.
func limitAfterOne(h *hub, limited answer) {
	h.answer("demo-owner/a", status(200, `{"private":false}`, "X-Ratelimit-Remaining", "0"))
	h.answer("demo-owner/b", limited)
}

// wantLimited is what is said of a, b, c and d after limitAfterOne.
func wantLimited(t *testing.T, h *hub, r result, name string) {
	t.Helper()
	r.want(t, name, 1, "1 problem, 2 unknown")
	if got := h.asked(); !slices.Equal(got, []string{"/repos/demo-owner/a", "/repos/demo-owner/b"}) {
		t.Errorf("asked %q", got)
	}
	r.wantLine(t, "root 1: a", "problem:", "outsiders can see it")
	r.wantLine(t, "root 1: b", "unknown:", "demo-owner/b", "not checked", "rate limit")
	r.wantLine(t, "root 1: c", "unknown:", "demo-owner/c", "not checked", "rate limit")
	r.wantLine(t, "root 1: d", "hint:", "demo-owner/d", "not checked", "rate limit")
}

func TestRateLimitStopsAskingCases(t *testing.T) {
	// covers: A2
	t.Parallel()
	for name, limited := range limitedAnswers() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHub(t)
			limitAfterOne(h, limited)
			r := conclude(h, noDeadline, told{"a", private}, told{"b", private}, told{"c", private}, told{"d", ""})
			wantLimited(t, h, r, name)
		})
	}
}

// One run of the command for each kind of case, to show that what GitHub says
// reaches the conclusion and the exit status.
func TestDoctorGitHubEndToEnd(t *testing.T) {
	// covers: A4
	t.Parallel()
	t.Run("unclear answer", func(t *testing.T) {
		t.Parallel()
		const name = "network failure"
		tc := unclearAnswers()[name]
		c := newCheckup(t)
		c.enable()
		c.onGitHub("notes", "private")
		c.onGitHub("stray", "")
		c.github.answer("demo-owner/notes", tc.answer)
		c.github.answer("demo-owner/stray", tc.answer)
		wantUnclear(t, c.doctor(), name, tc)
	})
	t.Run("rate limit", func(t *testing.T) {
		t.Parallel()
		const name = "403, nothing left"
		c := newCheckup(t)
		c.enable()
		c.onGitHub("a", "private")
		c.onGitHub("b", "private")
		c.onGitHub("c", "private")
		c.onGitHub("d", "")
		limitAfterOne(c.github, limitedAnswers()[name])
		wantLimited(t, c.github, c.doctor(), name)
	})
	t.Run("no credentials", func(t *testing.T) {
		t.Parallel()
		sendsNoCredentials(t)
	})
}

// Every unclear answer goes through one run of the command: a private repository
// and a clone that is not registered push to one remote for each of them.
func TestDoctorEveryUnclearAnswerWholeCommand(t *testing.T) {
	// covers: A2
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	cases := unclearAnswers()
	// The late ones go first: they are asked about first, and only their limit is
	// over.
	names := slices.Sorted(maps.Keys(cases))
	slices.SortStableFunc(names, func(a, b string) int {
		switch {
		case cases[a].late == cases[b].late:
			return 0
		case cases[a].late:
			return -1
		}
		return 1
	})
	var addresses []string
	late := 0
	for i, name := range names {
		repo := fmt.Sprintf("demo-owner/case%02d", i)
		addresses = append(addresses, "https://github.com/"+repo+".git")
		c.github.answer(repo, cases[name].answer)
		if cases[name].late {
			late++
		}
	}
	c.pushingTo("notes", "private", addresses...)
	c.pushingTo("stray", "", addresses...)
	c.timeout = func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		if late > 0 {
			late--
			return longPast(ctx, d)
		}
		return noDeadline(ctx, d)
	}

	r := c.doctor()
	r.want(t, "unclear answers", 4, fmt.Sprintf("0 problems, %d unknown", len(names)))
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			repo, reason := fmt.Sprintf("demo-owner/case%02d", i), cases[name].reason
			r.wantLine(t, "root 1: notes", "unknown:", repo, "not checked", reason)
			r.wantLine(t, "root 1: stray", "hint:", repo, "not checked", reason)
		})
	}
}

func TestDoctorQueryOrder(t *testing.T) {
	// covers: A5
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	// In the order of the paths: unregistered, public, private.
	c.onGitHub("a-stray", "")
	public := c.onGitHub("b-open", "public")
	private := c.onGitHub("c-closed", "private")
	// The same repository on GitHub, written in other ways: a second remote, and
	// clones that are registered otherwise or not at all.
	c.git(private, "remote", "add", "again", "https://github.com/Demo-Owner/C-Closed/")
	c.git(c.project("d-copy"), "remote", "add", "hub", "https://github.com/demo-owner/c-closed")
	// The fetch address is not asked about, every push address is.
	c.git(public, "remote", "set-url", "hub", "https://github.com/demo-owner/fetched-only.git")
	c.git(public, "remote", "set-url", "--add", "--push", "hub", "https://github.com/demo-owner/b-open.git")
	c.git(public, "remote", "set-url", "--add", "--push", "hub", "https://github.com/demo-owner/b-mirror.git")
	// A clone that is not registered of a repository that is registered private
	// is asked about with the private ones.
	c.git(c.project("e-copy"), "remote", "add", "hub", "https://github.com/demo-owner/f-late.git")
	c.onGitHub("f-late", "private")
	for _, name := range []string{"a-stray", "b-open", "b-mirror", "c-closed", "f-late"} {
		c.github.answer("demo-owner/"+name, captured(t, 200))
	}

	r := c.doctor()
	r.want(t, "a private repository that can be seen", 1, "2 problems, 0 unknown")
	want := []string{"/repos/demo-owner/c-closed", "/repos/demo-owner/f-late",
		"/repos/demo-owner/b-open", "/repos/demo-owner/b-mirror", "/repos/demo-owner/a-stray"}
	if got := c.github.asked(); !slices.EqualFunc(got, want, strings.EqualFold) {
		t.Errorf("asked %q, want %q", got, want)
	}
	// Every directory is told what was found about its remote.
	r.wantLine(t, "root 1: d-copy", "hint:", "outsiders can see it")
	r.wantLine(t, "root 1: e-copy", "hint:", "outsiders can see it")
	if n := strings.Count(strings.ToLower(r.section(t, "root 1: c-closed")), "demo-owner/c-closed"); n != 1 {
		t.Errorf("c-closed is told %d times:\n%s", n, r.out)
	}
}

// pushingTo makes a repository under src with a remote for each address,
// registered with visibility unless that is empty.
func (c *checkup) pushingTo(name, visibility string, addresses ...string) {
	c.t.Helper()
	dir := c.project(name)
	for i, address := range addresses {
		c.git(dir, "remote", "add", fmt.Sprintf("r%d", i), address)
	}
	if visibility != "" {
		c.registrations += entry(name, dir, visibility)
		c.config(c.registrations)
	}
}

// sendsNoCredentials runs doctor where credentials are at hand in many places,
// and looks at what it sends and at what the git it starts is given.
func sendsNoCredentials(t *testing.T) {
	t.Helper()
	c := newCheckup(t)
	c.enable()
	secret, user := "zq"+"secret0000", "zq"+"person"
	at := "@" // keeps the addresses from looking like those of mail
	for _, v := range []string{"GITHUB_TOKEN", "GH_TOKEN", "GIT_ASKPASS", "PRIVGUARD_TOKEN"} {
		c.env = append(c.env, v+"="+secret)
	}
	write(t, c.base, ".netrc", "machine api.github.com login "+user+" password "+secret+"\n")
	c.git(c.base, "config", "--global", "url.https://"+secret+at+"github.com/demo-owner/.insteadOf", "mine:")

	c.pushingTo("forms", "private",
		"https://"+user+":"+secret+at+"github.com/demo-owner/token.git",
		"git"+at+"github.com:demo-owner/scp.git",
		"github.com:demo-owner/scp-bare",
		"ssh://git"+at+"github.com"+":22/demo-owner/ssh.git",
		"ssh://git"+at+"ssh.github.com"+":443/demo-owner/port.git",
		"git+ssh://git"+at+"GitHub.com/demo-owner/plus",
		"mine:short")
	names := []string{"token", "scp", "scp-bare", "ssh", "port", "plus", "short"}
	for _, name := range names {
		c.github.answer("demo-owner/"+name, captured(t, 404))
	}
	// Not on GitHub: nothing is asked and nothing is said.
	c.pushingTo("elsewhere", "private",
		"https://"+user+":"+secret+at+"git.example.com/demo-owner/x.git",
		"git"+at+"git.example.com:demo-owner/x.git",
		"file:///nowhere/x.git", "/nowhere/github.com/x.git", "./near:by")
	// What cannot be recognised may be on GitHub.
	odd := []string{
		"git" + at + "work-alias:demo-owner/x.git",
		"git" + at + "github.com-work:demo-owner/x.git",
		"ssh://" + user + at + "alias/demo-owner/x.git",
		"https://" + user + ":" + secret + "/" + at + "github.com/demo-owner/x.git",
		"https://" + secret + at + "github.com/demo-owner",
		"git" + at + "github.com:demo-owner/a/b.git",
		"helper::" + secret,
	}
	for i, address := range odd {
		c.pushingTo(fmt.Sprintf("odd%d", i), "private", address)
	}
	c.pushingTo("odd-stray", "", odd[0])

	// Every git started from here on writes down which of these it was given.
	trace := filepath.Join(c.base, "trace")
	c.git(c.base, "config", "--global", "trace2.envVars", "GIT_TERMINAL_PROMPT,GITHUB_TOKEN,GH_TOKEN,GIT_ASKPASS,PRIVGUARD_TOKEN")
	c.git(c.base, "config", "--global", "trace2.eventTarget", trace)

	r := c.doctor()
	// The first is set by doctor itself: it shows that the trace is written.
	if got := readFile(t, trace); !strings.Contains(got, "GIT_TERMINAL_PROMPT") || strings.Contains(got, secret) {
		t.Errorf("git was given:\n%s", got)
	}
	r.want(t, "all forms", 4, "0 problems, 7 unknown")
	want := make([]string, len(names))
	for i, name := range names {
		want[i] = "/repos/demo-owner/" + name
		r.wantLine(t, "root 1: forms", "demo-owner/"+name, "outsiders cannot see it")
	}
	if got := c.github.asked(); !slices.Equal(got, want) {
		t.Errorf("asked %q, want %q", got, want)
	}
	r.wantNone(t, "root 1: elsewhere", "GitHub")
	r.wantNone(t, "root 1: elsewhere", "recognised")
	for i := range odd {
		r.wantLine(t, fmt.Sprintf("root 1: odd%d", i), "unknown:", "push address", "not recognised", "not checked")
	}
	r.wantLine(t, "root 1: odd-stray", "hint:", "push address", "not recognised", "not checked")
	for _, req := range c.github.seen {
		header := req.Header.Clone()
		agent := header.Get("User-Agent")
		header.Del("User-Agent")
		header.Del("Accept")
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.URL.User != nil || req.URL.RawQuery != "" ||
			req.Method != http.MethodGet || req.Body != nil || agent != "privguard" || len(header) != 0 {
			t.Errorf("sent %s %s, agent %q, headers %v", req.Method, req.URL.Redacted(), agent, header)
		}
	}
	for _, value := range []string{secret, user} {
		if strings.Contains(r.out+r.err, value) {
			t.Errorf("a credential is printed:\n%s%s", r.out, r.err)
		}
	}
}

func TestDoctorSendsNoCredentialsAlongRedirects(t *testing.T) {
	// covers: A6
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.onGitHub("moved", "private")
	c.onGitHub("away", "private")
	// A redirect on the same host is followed, without the cookie it came with.
	c.github.answer("demo-owner/moved", status(301, "", "Location", "https://api.github.com/repos/demo-owner/new",
		"Set-Cookie", "session="+word))
	c.github.answer("demo-owner/new", captured(t, 404))
	c.github.answer("demo-owner/away", status(301, "", "Location", "https://elsewhere.example.com/repos/demo-owner/away"))

	r := c.doctor()
	r.want(t, "redirects", 4, "0 problems, 1 unknown")
	r.wantLine(t, "root 1: moved", "ok:", "outsiders cannot see it")
	r.wantLine(t, "root 1: away", "unknown:", "status 301")
	for _, req := range c.github.seen {
		if req.URL.Host != "api.github.com" || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
			t.Errorf("sent %s with %v", req.URL.Redacted(), req.Header)
		}
	}
}

// The other ways GitHub limits the rate each go through one run of the command;
// "403, nothing left" does in TestDoctorGitHubEndToEnd.
func TestDoctorEveryRateLimitWholeCommand(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"429, nothing left", "403, retry after", "429, retry after"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			limited, ok := limitedAnswers()[name]
			if !ok {
				t.Fatal("no such answer")
			}
			c := newCheckup(t)
			c.enable()
			c.onGitHub("a", "private")
			c.onGitHub("b", "private")
			c.onGitHub("c", "private")
			c.onGitHub("d", "")
			limitAfterOne(c.github, limited)
			wantLimited(t, c.github, c.doctor(), name)
		})
	}
}
