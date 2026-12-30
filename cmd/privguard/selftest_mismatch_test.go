package main

import (
	"strings"
	"testing"
)

// covers: A2
func TestSelftestReportsMismatch(t *testing.T) {
	files := examOf(t, `- id: wrong-on-purpose
  op: text
  lines: [["secretive words ", "qa", "@", "zqmail.zz"]]
`)
	r := selftestOf(t.TempDir(), files, nil)
	r.want(t, "mismatch", 1, "exam wrong-on-purpose: unexpected: P2 email stdin:1, once, refused")
	for _, input := range []string{"secretive", "exams passed"} {
		if strings.Contains(r.out+r.err, input) {
			t.Errorf("the output holds %q:\n%s%s", input, r.out, r.err)
		}
	}
}
