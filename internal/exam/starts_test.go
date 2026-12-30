package exam

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

// taken is the one run of the whole exam in this package, with the number of
// times git was started for it.
type taken struct {
	report Report
	starts int
	err    error
}

var wholeOnce struct {
	sync.Once
	taken
}

// whole takes the whole exam once for all tests that ask about it. A script in
// front of git on PATH counts the starts: those of the root package and those
// that make the repositories alike.
func whole(t *testing.T) taken {
	t.Helper()
	wholeOnce.Do(func() {
		git, err := exec.LookPath("git")
		if err != nil {
			wholeOnce.err = err
			return
		}
		dir := t.TempDir()
		log := filepath.Join(dir, "starts")
		script := "#!/bin/sh\necho >> '" + log + "'\nexec '" + git + "' \"$@\"\n"
		if wholeOnce.err = os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o700); wholeOnce.err != nil {
			return
		}
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		set, err := Load(Files())
		if err != nil {
			wholeOnce.err = err
			return
		}
		wholeOnce.report, wholeOnce.err = set.Run(context.Background())
		raw, err := os.ReadFile(log)
		if err != nil {
			wholeOnce.err = err
			return
		}
		wholeOnce.starts = bytes.Count(raw, []byte("\n"))
	})
	if wholeOnce.err != nil {
		t.Fatal(wholeOnce.err)
	}
	return wholeOnce.taken
}

// passes fails on every difference of the whole exam.
func passes(t *testing.T) {
	t.Helper()
	for _, p := range whole(t).report.Problems {
		t.Error(p)
	}
}

// covers: A5
func TestExamGitStartsAreBounded(t *testing.T) {
	passes(t)
	if got := whole(t).starts; got == 0 || got > 600 {
		t.Errorf("the exam started git %d times, want at most 600", got)
	} else {
		t.Logf("the exam started git %d times", got)
	}
}
