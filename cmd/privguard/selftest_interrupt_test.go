package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// programMode makes the test binary run as privguard (see TestMain).
const programMode = "PRIVGUARD_TEST_PROGRAM"

// covers: A6
func TestSelftestInterruptedCleansUp(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, signal := range []string{"INT", "TERM"} {
		t.Run(signal, func(t *testing.T) {
			// The git that selftest finds sends it the signal and then waits
			// to be killed: the run is interrupted while it works.
			bin, temp := t.TempDir(), t.TempDir()
			script := "#!/bin/sh\nkill -" + signal + " $PPID\nexec sleep 30 >/dev/null 2>&1\n"
			if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(self, "selftest")
			cmd.Env = append(os.Environ(), programMode+"=1", "TMPDIR="+temp,
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != exitError || !strings.Contains(string(out), "interrupted") {
				t.Errorf("ended with %v, want exit %d and \"interrupted\"\n%s", err, exitError, out)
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
