package main

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/andrewrong/privguard/internal/exam"
)

// covers: A2
func TestSelftestReportsMismatch(t *testing.T) {
	files := fstest.MapFS{}
	err := fs.WalkDir(exam.Files(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(exam.Files(), name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	files["cases/zz.yaml"] = &fstest.MapFile{Data: []byte(`- id: wrong-on-purpose
  op: text
  lines: [["secretive words ", "qa", "@", "zqmail.zz"]]
`)}
	var out, errs bytes.Buffer
	code := run(app{dir: t.TempDir(), stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
		getenv: func(string) string { return "" }, exams: files}, []string{"selftest"})
	r := result{code, out.String(), errs.String()}
	r.want(t, "mismatch", 1, "exam wrong-on-purpose: unexpected: P2 email stdin:1, once, refused")
	for _, input := range []string{"secretive", "exams passed"} {
		if strings.Contains(r.out+r.err, input) {
			t.Errorf("the output holds %q:\n%s%s", input, r.out, r.err)
		}
	}
}
