package exam

import "testing"

// passes runs the input as the only cases and expects every one to be answered
// as it says.
func passes(t *testing.T, input string) {
	t.Helper()
	if got := problems(t, withCases(t, input)); len(got) > 0 {
		t.Errorf("problems: %q", got)
	}
}

// A case can put commits on a second branch, and on a tag that no branch
// reaches.
//
// covers: A2
func TestExamCaseReachesSideRefs(t *testing.T) {
	t.Parallel()
	passes(t, `- id: q
  op: scan
  commits:
    - files: [{path: a.txt, lines: [one]}]
  branches:
    - name: side
      commits:
        - files: [{path: b.txt, lines: [["qa", "@", "zqmail.zz"]]}]
  tags:
    - name: v1
      commits:
        - files: [{path: c.txt, lines: [["qb", "@", "zqmail.zz"]]}]
  want:
    - {rule: P2, kind: email, file: b.txt, line: 1}
    - {rule: P2, kind: email, file: c.txt, line: 1}
`)
}

// An annotated tag can point to another one, which no ref names.
//
// covers: A3
func TestExamCaseNestsTags(t *testing.T) {
	t.Parallel()
	for _, op := range []string{opPush, opScan} {
		passes(t, `- id: q
  op: `+op+`
  commits:
    - files: [{path: a.txt, lines: [one]}]
  tags:
    - name: outer
      inner: {name: inner, message: ["qa", "@", "zqmail.zz"]}
  want:
    - {rule: P2, kind: email, file: "tag:inner message", line: 1}
`)
	}
}
