package coverage_test

import (
	"context"
	"io"
	"os"
	"os/signal"
	"strings"
	"testing"
	"time"

	"github.com/andrewrong/privguard/internal/coverage"
)

// modelMain runs ModelMain with args and returns its exit status and both
// outputs.
func modelMain(t *testing.T, timeout time.Duration, args ...string) (int, string, string) {
	t.Helper()
	var out, errs strings.Builder
	code := coverage.ModelMain(context.Background(), coverage.Model{
		Files:  paperFiles(paperCase("health-a", "health", "plain", "gran catch-me", "catch-me")),
		Checks: coverage.RealChecks(), Today: today, Timeout: timeout,
	}, args, &out, &errs)
	return code, out.String(), errs.String()
}

// Without a command nothing is started, git included. The count is through
// PATH, so the test does not run beside others.
//
// covers: A4
func TestModelPaperNeedsCommand(t *testing.T) {
	starts := countGit(t)
	for _, args := range [][]string{nil, {"--"}, {"--", ""}, {"some-model"}, {"-x", "--", "some-model"}} {
		code, out, errs := modelMain(t, time.Minute, args...)
		if code != 2 || out != "" || !strings.Contains(errs, "go run ./internal/coverage/report model -- ") {
			t.Errorf("%q: exit code %d, printed %q and %q", args, code, out, errs)
		}
	}
	if n := starts(); n != 0 {
		t.Errorf("%d starts of git", n)
	}
}

// playModel makes the test program itself the model command.
const playModel = "play-model"

// TestMain plays the model when the program is started as one: it reads the
// prompt from standard input and does what its first argument says.
func TestMain(m *testing.M) {
	if len(os.Args) < 3 || os.Args[1] != playModel {
		os.Exit(m.Run())
	}
	prompt, err := io.ReadAll(os.Stdin)
	entries, dirErr := os.ReadDir(".")
	switch {
	case err != nil || dirErr != nil || len(entries) != 0:
		os.Exit(1) // it starts in an empty directory
	case os.Args[2] == "answer":
		_, _ = os.Stdout.Write(marking(string(prompt)))
	case os.Args[2] == "hang":
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt)
		<-stop
	default:
		os.Exit(1)
	}
	os.Exit(0)
}

// command are the arguments that make this program the model.
func command(does string) []string {
	return []string{"--", os.Args[0], playModel, does, "--token=qq-argument"}
}

// covers: A5
func TestModelPaperReport(t *testing.T) {
	t.Parallel()
	code, out, errs := modelMain(t, time.Minute, command("answer")...)
	if code != 0 {
		t.Errorf("exit code %d\n%s", code, errs)
	}
	holdsAll(t, out, "| 家人和健康 | 1 | 1 | 0 | 0 |  |\n")
	for _, hidden := range []string{"catch-me", "gran", "qq-argument", playModel, os.Args[0]} {
		if strings.Contains(out+errs, hidden) {
			t.Errorf("%q is printed:\n%s%s", hidden, out, errs)
		}
	}
}

// A command that fails or does not end in time gives no answer.
//
// covers: A3
func TestModelPaperNoAnswerOfCommand(t *testing.T) {
	t.Parallel()
	for does, timeout := range map[string]time.Duration{"fail": time.Minute, "hang": 200 * time.Millisecond} {
		t.Run(does, func(t *testing.T) {
			t.Parallel()
			code, out, errs := modelMain(t, timeout, command(does)...)
			if code != 2 {
				t.Errorf("exit code %d, want 2\n%s", code, errs)
			}
			holdsAll(t, out, "| 家人和健康 | 1 | 0 | 0 | 1 |  |\n", "## 没有结果的批次\n")
			if strings.Contains(out+errs, "qq-argument") {
				t.Errorf("an argument is printed:\n%s%s", out, errs)
			}
		})
	}
	t.Run("cannot start", func(t *testing.T) {
		t.Parallel()
		code, out, errs := modelMain(t, time.Minute, "--", "./no-such-program", "--token=qq-argument")
		if code != 2 || out != "" || !strings.Contains(errs, "cannot be started") || strings.Contains(errs, "qq-argument") {
			t.Errorf("exit code %d, printed %q and %q", code, out, errs)
		}
	})
}
