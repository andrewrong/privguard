package main

import (
	"strings"
	"testing"
)

// precise is an invented amount with more than three significant digits. Test
// lines are assembled at run time so this file holds none of them.
var precise = "123" + "45"

// amountLine is a line "<field>: <value>".
func amountLine(field, value string) string { return field + ": " + value + "\n" }

// privateHome registers repo as private, with a words list.
func privateHome(t *testing.T, repo string) string {
	t.Helper()
	return newHome(t, registered(repo, "private", ""), word+"\n")
}

// covers: A1
func TestCheckPushRemindsPreciseAmount(t *testing.T) {
	t.Parallel()
	for _, visibility := range []string{"public", "private"} {
		repo := newRepo(t)
		commit(t, repo, "testdata/a.json", "{\n"+amountLine(`"amount"`, precise)+"}\n")
		got := checkPush(t, repo, newHome(t, registered(repo, visibility, ""), word+"\n"))
		got.want(t, visibility, 0)
		if !strings.Contains(got.err, "testdata/a.json:2\n") {
			t.Errorf("%s: no reminder for testdata/a.json:2 on stderr:\n%s", visibility, got.err)
		}
		if got.out != "" {
			t.Errorf("%s: stdout %q, want nothing", visibility, got.out)
		}
	}
}

// covers: A3
func TestComputedMarkerSilencesReminder(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, "testdata/a.txt", "cost: "+precise+" // privguard:computed\n"+amountLine("cost", precise))
	got := checkPush(t, repo, privateHome(t, repo))
	got.want(t, "marker", 0, "testdata/a.txt:2\n")
	if strings.Contains(got.err, "testdata/a.txt:1\n") {
		t.Errorf("the marked line is reminded:\n%s", got.err)
	}
}

// covers: A6
func TestReminderHidesValuesAndIsCapped(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	// Two commits add the same places: each is listed once.
	commit(t, repo, "testdata/a.txt", strings.Repeat(amountLine("qty", precise), 23))
	commit(t, repo, "testdata/a.txt", strings.Repeat(amountLine("qty", "678"+"91"), 23))
	got := checkPush(t, repo, privateHome(t, repo))
	got.want(t, "many", 0, "testdata/a.txt:1\n", "testdata/a.txt:20\n", "and 3 more", "docs/test-data.md")
	if n := strings.Count(got.err, "testdata/a.txt:"); n != 20 {
		t.Errorf("%d places listed, want 20:\n%s", n, got.err)
	}
	if strings.Contains(got.err, precise) || strings.Contains(got.err, "678"+"91") {
		t.Errorf("the reminder repeats a value:\n%s", got.err)
	}
	if !strings.HasSuffix(got.err, "docs/test-data.md\n") {
		t.Errorf("the reminder does not end with the standard:\n%s", got.err)
	}
}

// covers: A2
func TestScanRemindsPreciseAmount(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := privateHome(t, repo)
	// Only HEAD counts: the first file is gone before the scan.
	commit(t, repo, "testdata/old.txt", amountLine("amount", precise))
	git(t, repo, "rm", "-q", "testdata/old.txt")
	git(t, repo, "commit", "-q", "-m", "work")
	clean := invoke(t, repo, "", nil, "scan", "--home", home, repo)
	clean.want(t, "history only", 0)
	if !onlyCounts(clean.err) {
		t.Errorf("a value of the history is reminded:\n%s", clean.err)
	}
	commit(t, repo, "testdata/new.txt", "x\n"+amountLine("amount", precise))
	got := invoke(t, repo, "", nil, "scan", "--home", home, repo)
	got.want(t, "head", 0, "docs/test-data.md")
	if !strings.Contains(got.err, "testdata/new.txt:2\n") || got.out != "" {
		t.Errorf("want testdata/new.txt:2 on stderr and nothing on stdout:\nstdout %s\nstderr %s", got.out, got.err)
	}
	// A refused repository keeps its exit code and findings.
	commit(t, repo, "b.txt", word+"\n")
	refused := invoke(t, repo, "", nil, "scan", "--home", home, repo)
	refused.want(t, "refused", 1, "b.txt:1: owner-literal")
	if !strings.Contains(refused.err, "testdata/new.txt:2\n") || strings.Contains(refused.out, "testdata/") {
		t.Errorf("want the reminder on stderr only:\nstdout %s\nstderr %s", refused.out, refused.err)
	}
}

// The marker is for the reminder only: it lets no rule pass, on push or scan.
func TestComputedMarkerDoesNotAllowFindings(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := privateHome(t, repo)
	commit(t, repo, "testdata/a.txt", "amount: "+precise+" "+email+" privguard:computed\n")
	for name, got := range map[string]result{
		"push": checkPush(t, repo, home),
		"scan": invoke(t, repo, "", nil, "scan", "--home", home, repo),
	} {
		got.want(t, name, 1, "email [P2]")
		if strings.Contains(got.err, "testdata/a.txt:1\n") {
			t.Errorf("%s: the marked line is reminded:\n%s", name, got.err)
		}
	}
}
