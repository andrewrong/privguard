package main

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// homePath is a path the rules refuse, assembled so that this file passes them.
var homePath = strings.Join([]string{"", "Users", "zqsomeone", "notes"}, "/")

var (
	refusedLine = regexp.MustCompile(`(?m): (\S+) \[P\d\]$`)
	refusedKind = regexp.MustCompile(`(?m)^  (?:problem|hint): .*?is refused: (\d+) findings? of (\S+?);`)
)

// refusedByPush is the number of findings of each kind that check-push reports
// when every local branch of dir is pushed.
func (c *checkup) refusedByPush(dir string) map[string]int {
	c.t.Helper()
	var lines strings.Builder
	for _, l := range strings.Split(c.git(dir, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads"), "\n") {
		ref, id, _ := strings.Cut(strings.TrimSpace(l), " ")
		lines.WriteString(ref + " " + id + " " + ref + " " + strings.Repeat("0", 40) + "\n")
	}
	pushed := invoke(c.t, dir, lines.String(), nil, "check-push", "--home", c.home)
	pushed.want(c.t, "check-push", 1)
	found := map[string]int{}
	for _, m := range refusedLine.FindAllStringSubmatch(pushed.out, -1) {
		found[m[1]]++
	}
	return found
}

// forecast is the number of findings of each kind that the section title says a
// push is refused for.
func (r result) forecast(t *testing.T, title string) map[string]int {
	t.Helper()
	found := map[string]int{}
	for _, m := range refusedKind.FindAllStringSubmatch(r.section(t, title), -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		found[m[2]] += n
	}
	return found
}

// covers: A1
func TestDoctorForecastMatchesCheckPush(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.config(entry("demo", dir, "public"))
	c.commit(dir, "one.txt", "to "+email+"\nby "+word+"\n")
	c.commit(dir, "two.txt", "in "+homePath+"\nto "+email+"\n")
	c.commit(dir, "k.pem", "x\n")
	c.commit(dir, "data.csv", "x\n")
	c.commitAs(dir, email, noreply)

	want := c.refusedByPush(dir)
	for _, kind := range []string{"email", "owner-literal", "abs-path", "forbidden-file", "file-type-not-allowed", "author-email"} {
		if want[kind] == 0 {
			t.Fatalf("check-push does not refuse for %s: %v", kind, want)
		}
	}
	r := c.doctor()
	r.want(t, "public", 1)
	if got := r.forecast(t, "root 1: work"); !maps.Equal(got, want) {
		t.Errorf("forecast %v, check-push %v\n%s", got, want, r.out)
	}
	r.wantLine(t, "root 1: work", "problem:", "2 findings of email;", "fix: email is")

	// The new file type only reminds in a private repository.
	c.config(entry("demo", dir, "private"))
	want = c.refusedByPush(dir)
	r = c.doctor()
	r.want(t, "private", 1)
	if got := r.forecast(t, "root 1: work"); !maps.Equal(got, want) {
		t.Errorf("forecast %v, check-push %v\n%s", got, want, r.out)
	}
	r.wantLine(t, "root 1: work", "hint:", "not refused", "1 place of file-type-not-allowed")

	// Nobody may ever push a clone that is not registered.
	c.config("")
	r = c.doctor()
	r.want(t, "not registered", 0)
	r.wantLine(t, "root 1: work", "hint:", "2 findings of email;")

	// Nothing to push, nothing to say.
	c.git(dir, "push", "-q", "--no-verify", "origin", "main")
	c.doctor().wantNone(t, "root 1: work", "unpushed")
}

// covers: A2
func TestDoctorForecastsFirstPush(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	alone, fresh := filepath.Join(c.src, "alone"), filepath.Join(c.src, "fresh")
	remote := filepath.Join(c.base, "remotes", "fresh.git")
	c.git(c.base, "init", "-q", "--bare", remote)
	for _, dir := range []string{alone, fresh} {
		c.git(c.base, "init", "-q", "-b", "main", dir)
		c.commit(dir, "a.txt", "to "+email+"\n")
		c.commit(dir, "k.pem", "x\n")
	}
	c.git(fresh, "remote", "add", "origin", remote) // and never pushed to

	r := c.doctor()
	for _, title := range []string{"root 1: alone", "root 1: fresh"} {
		r.wantLine(t, title, "1 finding of email;")
		r.wantLine(t, title, "1 finding of forbidden-file;")
	}
}

// covers: A3
func TestDoctorForecastHidesValues(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.config(entry("demo", dir, "public") + "[[vault]]\nname = \"filled\"\ncommand = [\"touch\", \"ran\"]\n")
	fill(t, c.home, "filled", refreshedAt, total)
	c.commit(dir, word+".txt", "zqsecretline to "+email+" by "+word+"\nin "+homePath+"\npaid = "+totalAgain+"\n")
	c.commitAs(dir, email, email)
	c.git(dir, "branch", word)

	r := c.doctor()
	r.wantLine(t, "root 1: work", "1 finding of real-data;")
	r.wantLine(t, "root 1: work", "1 finding of email;")
	for _, secret := range []string{email, word, homePath, "zqsomeone", "zqsecretline", total, totalAgain} {
		if strings.Contains(r.out+r.err, secret) {
			t.Errorf("the output holds %q:\n%s%s", secret, r.out, r.err)
		}
	}
}

// covers: A4
func TestDoctorForecastCountsOnce(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.commit(dir, "b.txt", "to "+email+"\n")
	c.git(dir, "branch", "second")
	c.git(dir, "branch", "third")
	c.git(dir, "checkout", "-q", "third")
	c.commit(dir, "c.txt", "in "+homePath+"\n")

	r := c.doctor()
	r.wantLine(t, "root 1: work", "1 finding of email;")
	r.wantLine(t, "root 1: work", "1 finding of abs-path;")
}

// covers: A5
func TestDoctorForecastTimeoutIsUnknown(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	slow, broken, last := c.project("a slow"), c.project("b broken"), c.project("c last")
	for _, dir := range []string{slow, broken, last} {
		c.commit(dir, "b.txt", "to "+email+"\n")
	}
	// An object the check has to read is gone.
	blob := c.git(broken, "rev-parse", "HEAD:b.txt")
	if err := os.Remove(filepath.Join(broken, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	// The limit of the first repository has passed before its trial starts.
	trials := 0
	c.timeout = func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		if trials++; trials == 1 {
			return context.WithDeadline(ctx, time.Unix(0, 0))
		}
		return context.WithCancel(ctx)
	}

	r := c.doctor()
	r.want(t, "a timeout and an error", 4)
	for _, title := range []string{"root 1: a slow", "root 1: b broken"} {
		r.wantLine(t, title, "unknown:", "unpushed commits")
		r.wantNone(t, title, "finding")
	}
	r.wantLine(t, "root 1: c last", "1 finding of email;")
}

// covers: A6
func TestDoctorForecastWithoutWords(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	public, private, other := c.project("public"), c.project("private"), c.project("other")
	c.project("done")
	c.config(entry("one", public, "public") + entry("two", private, "private"))
	for _, dir := range []string{public, private, other} {
		c.commit(dir, "b.txt", "to "+email+"\n")
	}
	if err := os.Remove(filepath.Join(c.home, "words", "global.txt")); err != nil {
		t.Fatal(err)
	}

	r := c.doctor()
	r.want(t, "no words", 1)
	r.wantLine(t, "root 1: public", "problem:", "unpushed commits is refused", "cannot judge", "words lists")
	r.wantLine(t, "root 1: other", "hint:", "unpushed commits is refused", "cannot judge", "words lists")
	// The built-in rules still judge a private repository.
	r.wantLine(t, "root 1: private", "problem:", "1 finding of email;")
	r.wantNone(t, "root 1: private", "cannot judge")
	r.wantNone(t, "root 1: done", "unpushed")
}
