package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// covers: A2
func TestFakeCheckFindsChangedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"a.fake.json", "b.fake.json", "c.fake.json"} {
		fakeOut(t, dir, `{"who":"Zorptown"}`, name).want(t, name, 0)
	}
	check := func(files ...string) result {
		return invoke(t, dir, "", nil, append([]string{"fake", "--check"}, files...)...)
	}
	if got := check("a.fake.json", "b.fake.json", filepath.Join(dir, "c.fake.json")); got != (result{}) {
		t.Errorf("matching files: %+v", got)
	}
	remove := func(name string) {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// One byte more, as a formatter may add, is a change.
	write(t, dir, "b.fake.json", read(t, dir, "b.fake.json")+"\n")
	got := check("a.fake.json", "b.fake.json", "c.fake.json")
	got.want(t, "changed", 1, "b.fake.json: changed")
	if strings.Contains(got.err, "a.fake.json") || strings.Contains(got.err, "c.fake.json") || got.out != "" {
		t.Errorf("want b.fake.json alone, on stderr:\n%s%s", got.out, got.err)
	}
	remove("a.fake.meta.json")
	remove("c.fake.json")
	write(t, dir, "d.fake.json", "{}\n")
	write(t, dir, "d.fake.meta.json", "not JSON")
	check("a.fake.json", "c.fake.json", "d.fake.json").want(t, "missing and unreadable", 1,
		"a.fake.json: the manifest is missing", "c.fake.json: the data file is missing", "d.fake.json: the manifest cannot be read")
	check("none.fake.json").want(t, "neither file", 1, "none.fake.json: the data file is missing")
	for _, args := range [][]string{
		{}, {"a.json"}, {"b.fake.meta.json"}, {"-"}, {"--seed", "1", "a.fake.json"},
		{"--keep", "who", "a.fake.json"}, {"--out", "e.fake.json", "a.fake.json"},
	} {
		got := check(args...)
		got.want(t, strings.Join(args, " "), 2, "fake --check")
	}
}

// covers: A4
func TestChecksRemindOfChangedFakeFile(t *testing.T) {
	t.Parallel()
	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	for _, name := range []string{"good.fake.json", "edited.fake.json", "bare.fake.json", "later.fake.json"} {
		fakeOut(t, repo, `{"who":"Zorptown"}`, name).want(t, name, 0)
	}
	push := func() {
		git(t, repo, "add", "-A")
		git(t, repo, "commit", "-q", "-m", "work")
	}
	scan := func() result { return invoke(t, repo, "", nil, "scan", "--home", home, repo) }
	push()
	for name, got := range map[string]result{"push": checkPush(t, repo, home), "scan": scan()} {
		quiet := got.err == "" || name == "scan" && onlyCounts(got.err)
		if got.code != 0 || got.out != "" || !quiet {
			t.Errorf("%s of matching files: %+v", name, got)
		}
	}

	write(t, repo, "edited.fake.json", "{}\n")
	if err := os.Remove(filepath.Join(repo, "bare.fake.meta.json")); err != nil {
		t.Fatal(err)
	}
	push()
	// The pushed version counts, not the work tree.
	write(t, repo, "good.fake.json", "[]\n")
	for name, got := range map[string]result{"push": checkPush(t, repo, home), "scan": scan()} {
		got.want(t, name, 0, "edited.fake.json: changed", "bare.fake.json: the manifest is missing")
		if got.out != "" || strings.Contains(got.err, "good.fake") || strings.Contains(got.err, "later.fake") {
			t.Errorf("%s: want the two files on stderr only:\n%s%s", name, got.out, got.err)
		}
	}

	// What the remote has is not part of the next push; a changed manifest is.
	git(t, repo, "checkout", "-q", "--", "good.fake.json")
	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	write(t, repo, "later.fake.meta.json", "{}\n")
	push()
	got := checkPush(t, repo, home)
	got.want(t, "next push", 0, "later.fake.json: the manifest cannot be read")
	if strings.Contains(got.err, "edited.fake") || strings.Contains(got.err, "bare.fake") {
		t.Errorf("files that are not pushed are reminded:\n%s", got.err)
	}
	// Removing a manifest leaves its data alone.
	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	git(t, repo, "rm", "-q", "good.fake.meta.json")
	push()
	checkPush(t, repo, home).want(t, "removed manifest", 0, "good.fake.json: the manifest is missing")

	// A refused push keeps its exit code and findings.
	commit(t, repo, "b.txt", word+"\n")
	refused := checkPush(t, repo, home)
	refused.want(t, "refused", 1, "b.txt@")
	if !strings.Contains(refused.err, "good.fake.json") || strings.Contains(refused.out, "good.fake") {
		t.Errorf("want the reminder on stderr only:\n%s\n%s", refused.out, refused.err)
	}
}
