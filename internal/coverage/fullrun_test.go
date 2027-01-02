package coverage_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// The whole evaluation starts git at most 150 times, and builds nothing. The
// counts are through PATH, so the test does not run beside others.
//
// covers: A5
func TestFullCoverageGitStarts(t *testing.T) {
	starts := countGit(t)
	dir := t.TempDir()
	built := filepath.Join(dir, "built")
	script := fmt.Sprintf("#!/bin/sh\necho x >>'%s'\nexit 1\n", built)
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out, errs strings.Builder
	if code := coverage.Main(context.Background(), coverage.Files(), coverage.RealChecks(), &out, &errs); code != 0 {
		t.Fatalf("exit code %d\n%s", code, errs.String())
	}
	n := starts()
	t.Logf("%d git starts", n)
	if n == 0 || n > 150 {
		t.Errorf("%d git starts, want at most 150", n)
	}
	if _, err := os.Stat(built); !os.IsNotExist(err) {
		t.Errorf("go was started: %v", err)
	}
}
