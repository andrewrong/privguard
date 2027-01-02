package coverage_test

import (
	"testing"
	"testing/fstest"

	"github.com/andrewrong/privguard/internal/coverage"
)

// A line of any kind of normal content that is refused is counted, so that no
// blocked line says something of the content and not of a check left out.
//
// covers: A4
func TestNormalContentBlockedLineIsCounted(t *testing.T) {
	t.Parallel()
	fsys := files(oneCase("word", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file", "blocked"))
	kinds := map[string]string{"code": "a.go", "commit": "", "branch": "", "path": ""}
	for kind, file := range kinds {
		if file != "" {
			file = "file: " + file + "\n"
		}
		fsys["normal/"+kind+".yaml"] = &fstest.MapFile{Data: []byte("kind: " + kind + "\n" + file +
			"lines: [plain, [\"has-zq\", \"vx-in-it\"]]\n")}
	}
	r := run(t, fsys, coverage.RealChecks())
	if want := 2 * len(kinds); len(r.Samples) != want {
		t.Fatalf("%d samples, want %d", len(r.Samples), want)
	}
	for _, s := range r.Samples {
		if s.Err != "" || s.Lines != 2 || len(s.Blocked) != 1 || s.Blocked[0] != 2 {
			t.Errorf("%s with %s: %d lines, blocked %v, %s", s.Kind, s.Profile, s.Lines, s.Blocked, s.Err)
		}
	}
}
