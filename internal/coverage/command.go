package coverage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard/internal/review"
)

// ModelTimeout is how long one call of the model command may run, as long as
// the daily review waits by default.
const ModelTimeout = 5 * time.Minute

const (
	modelUsage = "usage: go run ./internal/coverage/report model -- command [argument...]"
	// maxAnswer is the most a command may print.
	maxAnswer = 64 << 20
	// modelWaitDelay is how long the output of an ended command is waited for:
	// a process it leaves behind may hold it open.
	modelWaitDelay = 5 * time.Second
)

// Model is what ModelMain runs with.
type Model struct {
	Files   fs.FS
	Checks  Checks
	Today   time.Time
	Timeout time.Duration // of one call
}

// ModelMain runs the model paper with the command after "--" in args, prints the
// report to stdout and returns the exit status.
func ModelMain(ctx context.Context, m Model, args []string, stdout, stderr io.Writer) int {
	// A command is never taken for granted: it is given the cases and may cost
	// money.
	if len(args) < 2 || args[0] != "--" || args[1] == "" {
		fmt.Fprintln(stderr, modelUsage)
		return exitCannot
	}
	ask := func(ctx context.Context, prompt string) ([]byte, error) {
		return runModel(ctx, args[1:], m.Timeout, prompt)
	}
	return ModelReport(ctx, m.Files, m.Checks, m.Today, ask, stdout, stderr)
}

// runModel runs argv without a shell, in an empty directory, with prompt on its
// standard input. Its standard error is discarded, and no error repeats the
// command or anything it wrote.
func runModel(ctx context.Context, argv []string, timeout time.Duration, prompt string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "privguard-coverage-model-")
	if err != nil {
		return nil, fmt.Errorf("%w: no temporary directory can be made", review.ErrCannotStart)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// A program given by a relative path is meant from where the run began.
	program := argv[0]
	if strings.ContainsRune(program, os.PathSeparator) {
		if program, err = filepath.Abs(program); err != nil {
			return nil, review.ErrCannotStart
		}
	}
	cmd := exec.CommandContext(ctx, program, argv[1:]...)
	var out answerBuffer
	cmd.Dir, cmd.Stdin, cmd.Stdout = dir, strings.NewReader(prompt), &out
	// As the daily review starts its command.
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return name == "PRIVGUARD_HOME" || name == "PWD" || name == "OLDPWD"
	})
	cmd.Env = append(env, "PWD="+dir)
	cmd.WaitDelay = modelWaitDelay
	err = cmd.Run()
	var exited *exec.ExitError
	switch {
	case out.exceeded:
		return nil, fmt.Errorf("the command printed more than %d MiB", maxAnswer>>20)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("the command did not end within its time limit of %v", timeout)
	case errors.As(err, &exited):
		return nil, fmt.Errorf("the command failed: %v", exited.ProcessState)
	case err != nil && cmd.Process == nil: // the error would name the program
		return nil, review.ErrCannotStart
	case err != nil:
		return nil, errors.New("the output of the command cannot be read")
	}
	return out.data.Bytes(), nil
}

// answerBuffer holds at most maxAnswer bytes; more ends the writing.
type answerBuffer struct {
	data     bytes.Buffer
	exceeded bool
}

func (b *answerBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > maxAnswer {
		b.exceeded = true
		return 0, errors.New("the answer is too long")
	}
	return b.data.Write(p)
}
