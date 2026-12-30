package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/andrewrong/privguard/internal/review"
)

const (
	waitDelay = time.Second
	maxOutput = 64 << 20
)

// limitedOutput keeps at most maxOutput bytes; more calls stop and fails.
type limitedOutput struct {
	data     []byte
	exceeded bool
	stop     func()
}

func (o *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > maxOutput-len(o.data) {
		o.exceeded = true
		o.stop()
		return 0, errors.New("too much output")
	}
	o.data = append(o.data, p...)
	return len(p), nil
}

// program is a command of config.toml.
type program struct {
	argv  []string // the program and its arguments, no shell
	dir   string   // where it starts
	limit time.Duration
	env   []string  // nil: that of privguard
	stdin io.Reader // nil: none
	// status, when set, lets the command end with 1 too and receives how it
	// ended.
	status *int
}

// output is the standard output of p. Its standard error is discarded, and no
// error repeats anything the command wrote.
func (a app) output(ctx context.Context, p program) ([]byte, error) {
	ctx, cancel := a.withTimeout(ctx, p.limit)
	defer cancel()
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	out := &limitedOutput{stop: stop}
	cmd := exec.CommandContext(runCtx, p.argv[0], p.argv[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout = p.dir, p.env, p.stdin, out
	// A process the command leaves behind may hold its output open.
	cmd.WaitDelay = waitDelay
	err := cmd.Run()
	var exited *exec.ExitError
	if p.status != nil && errors.As(err, &exited) && exited.ExitCode() == 1 {
		*p.status, err = 1, nil
	}
	switch {
	case out.exceeded:
		return nil, fmt.Errorf("the command printed more than %d MiB", maxOutput>>20)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("the command did not end within its time limit of %v", p.limit)
	case errors.As(err, &exited):
		return nil, fmt.Errorf("the command failed: %v", exited.ProcessState)
	case errors.Is(err, exec.ErrWaitDelay):
		return nil, errors.New("the command ended but its output stayed open")
	case err != nil && cmd.Process == nil: // the error would name the program's path
		return nil, review.ErrCannotStart
	case err != nil:
		return nil, errors.New("the output of the command cannot be read")
	}
	return out.data, nil
}
