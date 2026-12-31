package exam

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var full struct {
	once      sync.Once
	report    Report
	gitStarts int
	err       error
}

// fullRun is the report of the whole built-in exam. It is taken once: a run
// starts git hundreds of times. The starts are counted by a git in front of
// the real one, so that those of the program and of the exam both count.
func fullRun(t *testing.T) Report {
	t.Helper()
	full.once.Do(func() {
		real, err := exec.LookPath("git")
		if err != nil {
			full.err = err
			return
		}
		bin := t.TempDir()
		log := filepath.Join(bin, "starts")
		script := "#!/bin/sh\necho >> '" + log + "'\nexec '" + real + "' \"$@\"\n"
		if full.err = os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); full.err != nil {
			return
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		var set Set
		if set, full.err = Load(Files()); full.err != nil {
			return
		}
		if full.report, full.err = set.Run(context.Background()); full.err != nil {
			return
		}
		var starts []byte
		starts, full.err = os.ReadFile(log)
		full.gitStarts = strings.Count(string(starts), "\n")
	})
	if full.err != nil {
		t.Fatal(full.err)
	}
	return full.report
}

// covers: A5
func TestExamGitStartsAreBounded(t *testing.T) {
	const most = 650
	if p := fullRun(t).Problems; len(p) > 0 {
		t.Fatalf("problems: %q", p)
	}
	if full.gitStarts == 0 || full.gitStarts > most {
		t.Errorf("a run of the exam starts git %d times, want at most %d", full.gitStarts, most)
	}
}
