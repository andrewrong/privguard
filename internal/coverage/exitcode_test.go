package coverage_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/coverage"
)

// covers: A4
func TestCoverageExitCodes(t *testing.T) {
	t.Parallel()
	word := func(id, want string) string {
		return oneCase(id, "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file, push", want)
	}
	blind := coverage.RealChecks()
	blind.File = func(*privguard.Scanner, string, []byte) []privguard.Finding { return nil }
	broken := coverage.RealChecks()
	broken.Push = func(context.Context, privguard.PushCheck, string, []privguard.PushRef) error {
		return errors.New("cannot check zqvx")
	}
	for name, c := range map[string]struct {
		files  fstest.MapFS
		checks coverage.Checks
		code   int
		says   string
	}{
		"all as recorded": {files(word("word", "blocked")), coverage.RealChecks(), 0, "通过 2"},
		"a known miss": {files(word("word", "blocked"), oneCase("unseen", "person", `["Qzv"]`, `["Qzv"]`, "file", "known_miss")),
			coverage.RealChecks(), 0, "已知漏报 1"},
		"blocked is missed": {files(word("word", "blocked")), blind, 1, "[live] word（联系方式）× 提交的文件：现在漏了"},
		"masked is missed":  {files(word("word", "masked")), blind, 1, "word"},
		"a check fails":     {files(word("word", "blocked")), broken, 2, "[live] word（联系方式）× 推送：没跑成"},
		"an unknown key":    {files("- {id: word, zqvx: 1}\n"), coverage.RealChecks(), 2, ""},
		"an unknown type": {files(oneCase("word", "zqvx", `["zq", "vx"]`, `["zq", "vx"]`, "file", "blocked")),
			coverage.RealChecks(), 2, ""},
		"no YAML":  {files("- {id: [\n"), coverage.RealChecks(), 2, ""},
		"no cases": {fstest.MapFS{}, coverage.RealChecks(), 2, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out, errs strings.Builder
			code := coverage.Main(context.Background(), c.files, c.checks, &out, &errs)
			if code != c.code {
				t.Errorf("exit code %d, want %d\n%s%s", code, c.code, out.String(), errs.String())
			}
			if !strings.Contains(out.String(), c.says) {
				t.Errorf("no %q in:\n%s", c.says, out.String())
			}
			if said := out.String() + errs.String(); strings.Contains(said, "zqvx") {
				t.Errorf("a value is printed:\n%s", said)
			}
			if c.code == 2 && c.says == "" && errs.Len() == 0 {
				t.Error("nothing says why")
			}
		})
	}
}
