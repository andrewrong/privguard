package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// selftestMode makes the test binary run selftest as a process of its own,
// which a signal can reach.
const selftestMode = "PRIVGUARD_TEST_SELFTEST"

func playSelftest() {
	var cases strings.Builder
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		cases.WriteString("- id: " + id + "\n  op: push\n  commits:\n    - files: [{path: a.txt, lines: [one]}]\n")
	}
	files, err := smallExams(cases.String())
	if err != nil {
		os.Exit(95)
	}
	os.Exit(run(app{dir: ".", stdin: strings.NewReader(""), stdout: os.Stdout, stderr: os.Stderr,
		getenv: os.Getenv, exams: files}, []string{"selftest"}))
}

// covers: A6
func TestSelftestInterruptedCleansUp(t *testing.T) {
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	for _, signal := range []string{"INT", "TERM"} {
		t.Run(signal, func(t *testing.T) {
			bin, temp := t.TempDir(), t.TempDir()
			// Every git that selftest starts first signals selftest.
			script := "#!/bin/sh\nkill -" + signal + " $PPID\nexec '" + real + "' \"$@\"\n"
			if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(context.Background(), os.Args[0])
			cmd.Env = append(os.Environ(), selftestMode+"=1", "TMPDIR="+temp,
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(string(out), "not run: interrupted") {
				t.Errorf("exit %d (%v), want 2 and that it was interrupted:\n%s", code, err, out)
			}
			left, err := os.ReadDir(temp)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range left {
				t.Errorf("left behind: %s", e.Name())
			}
		})
	}
}
