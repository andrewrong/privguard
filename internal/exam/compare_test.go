package exam

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// withCases are the embedded exam files with cases as the only cases.
func withCases(t *testing.T, cases string) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{"cases/one.yaml": {Data: []byte(cases)}}
	err := fs.WalkDir(Files(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(name, "cases/") {
			return err
		}
		data, err := fs.ReadFile(Files(), name)
		out[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func problems(t *testing.T, fsys fs.FS) []string {
	t.Helper()
	set, err := Load(fsys)
	if err != nil {
		t.Fatal(err)
	}
	report, err := set.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return report.Problems
}

// covers: A2
func TestExamComparesExactly(t *testing.T) {
	// Line 2 holds two addresses (one hit after the other), line 3 a value that
	// is only advised about.
	t.Parallel()
	const input = `- id: q1
  op: text
  lines:
    - hello
    - ["qa", "@", "zqmail.zz and qb", "@", "zqmail.zz"]
    - ["api_", "key = ", "Zq8vN2", "mK5xR9", "tB3wL7"]
  want:
`
	const email = "    - {rule: P2, kind: email, file: stdin, line: 2, count: 2}\n"
	const generic = "    - {rule: P1, kind: generic-secret, file: stdin, line: 3, warn: true}\n"
	for name, c := range map[string]struct {
		want     string
		problems []string
	}{
		"as expected":          {email + generic, nil},
		"order does not count": {generic + email, nil},
		"a hit is not expected": {email, []string{
			"exam q1: unexpected: P1 generic-secret stdin:3, once, reminder"}},
		"an expected hit is missing": {email + generic + "    - {rule: P2, kind: phone, file: stdin, line: 1}\n", []string{
			"exam q1: missing: P2 phone stdin:1, once, refused"}},
		"another line": {strings.Replace(email, "line: 2", "line: 1", 1) + generic, []string{
			"exam q1: missing: P2 email stdin:1, 2 times, refused",
			"exam q1: unexpected: P2 email stdin:2, 2 times, refused"}},
		"another number of times": {strings.Replace(email, "count: 2", "count: 1", 1) + generic, []string{
			"exam q1: missing: P2 email stdin:2, once, refused",
			"exam q1: unexpected: P2 email stdin:2, 2 times, refused"}},
		"refusal for a reminder": {email + strings.Replace(generic, ", warn: true", "", 1), []string{
			"exam q1: missing: P1 generic-secret stdin:3, once, refused",
			"exam q1: unexpected: P1 generic-secret stdin:3, once, reminder"}},
		"another rule": {strings.Replace(email, "P2", "P4", 1) + generic, []string{
			"exam q1: missing: P4 email stdin:2, 2 times, refused",
			"exam q1: unexpected: P2 email stdin:2, 2 times, refused"}},
	} {
		if got := problems(t, withCases(t, input+c.want)); !slices.Equal(got, c.problems) {
			t.Errorf("%s: problems %q, want %q", name, got, c.problems)
		}
	}
}

// A file name comes from the input: one the exam does not expect is named only
// when it can hold no value.
func TestExamWithholdsUnexpectedFileNames(t *testing.T) {
	t.Parallel()
	const input = `- id: q2
  op: push
  words: ["zqalias"]
  commits:
    - files:
        - path: ["zq", "alias.txt"]
          lines: [["zq", "alias"]]
        - path: plain/a.txt
          lines: [["zq", "alias"]]
`
	got := strings.Join(problems(t, withCases(t, input)), "\n")
	if strings.Contains(got, "zqalias") || !strings.Contains(got, "plain/a.txt:1") || !strings.Contains(got, "(file name withheld)") {
		t.Errorf("problems:\n%s", got)
	}
}
