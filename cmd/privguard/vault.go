package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard/internal/vault"
)

const (
	defaultTimeout = 120 * time.Second
	waitDelay      = time.Second
	maxOutput      = 64 << 20
)

// vault runs "vault refresh". It prints counts and line numbers only: what the
// source command writes may be real data.
func (a app) vault(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("vault refresh", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home := flags.String("home", "", "config directory")
	if len(args) == 0 || args[0] != "refresh" || flags.Parse(args[1:]) != nil || flags.NArg() != 1 {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	if err := a.refresh(ctx, *home, flags.Arg(0)); err != nil {
		fmt.Fprintf(a.stderr, "privguard vault refresh: nothing stored: %v\n", err)
		return exitError
	}
	return exitClean
}

// refresh adds the values of the source called name to its vault.
func (a app) refresh(ctx context.Context, home, name string) error {
	source, err := findVault(home, name)
	if err != nil {
		return err
	}
	output, err := a.runSource(ctx, home, source)
	if err != nil {
		return err
	}
	values, err := parseValues(string(output))
	if err != nil {
		return err
	}
	// Checked before Add, which writes a refresh even when it stores nothing.
	if !slices.ContainsFunc(values, func(v vault.Value) bool { return vault.Accepts(v.Text) }) {
		return errors.New("the command printed no value that can be stored")
	}
	v, err := vault.Open(home, source.Name)
	if err != nil {
		return err
	}
	res, err := v.Add(a.now(), values)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "privguard vault refresh: read %d, accepted %d, new %d, too short %d\n",
		len(values), len(values)-res.Skipped, res.Added, res.Skipped)
	return nil
}

// findVault is the [[vault]] of the config directory called name.
func findVault(home, name string) (vaultConfig, error) {
	if home == "" {
		return vaultConfig{}, errors.New("no config directory: pass --home or set " + homeEnv)
	}
	cfg, err := loadConfig(home)
	if err != nil {
		return vaultConfig{}, err
	}
	i := slices.IndexFunc(cfg.Vaults, func(v vaultConfig) bool { return v.Name == name })
	if i < 0 {
		return vaultConfig{}, errors.New("config.toml has no [[vault]] of that name")
	}
	return cfg.Vaults[i], nil
}

// parseValues reads the lines "category<TAB>value" of a source command; empty
// lines are ignored. An error names a line by its number only.
func parseValues(output string) ([]vault.Value, error) {
	var values []vault.Value
	number := 0
	for line := range strings.SplitSeq(output, "\n") {
		number++
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		category, text, ok := strings.Cut(line, "\t")
		// "_" is a category of the library, not of this format.
		if !ok || !vault.ValidCategory(category) || strings.Contains(category, "_") ||
			text == "" || strings.Contains(text, "\t") {
			return nil, fmt.Errorf("line %d of the command's output is not \"category<TAB>value\"", number)
		}
		values = append(values, vault.Value{Category: category, Text: text})
	}
	return values, nil
}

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

// runSource is the standard output of the command of source, run in the config
// directory. Its standard error is discarded, and no error repeats anything the
// command wrote.
func (a app) runSource(ctx context.Context, home string, source vaultConfig) ([]byte, error) {
	limit := defaultTimeout
	if source.Timeout != nil {
		limit = time.Duration(*source.Timeout) * time.Second
	}
	ctx, cancel := a.withTimeout(ctx, limit)
	defer cancel()
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	out := &limitedOutput{stop: stop}
	cmd := exec.CommandContext(runCtx, source.Command[0], source.Command[1:]...)
	cmd.Dir, cmd.Stdout = home, out
	// A process the command leaves behind may hold its output open.
	cmd.WaitDelay = waitDelay
	err := cmd.Run()
	var exited *exec.ExitError
	switch {
	case out.exceeded:
		return nil, fmt.Errorf("the command printed more than %d MiB", maxOutput>>20)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("the command did not end within its time limit of %v", limit)
	case errors.As(err, &exited):
		return nil, fmt.Errorf("the command failed: %v", exited.ProcessState)
	case errors.Is(err, exec.ErrWaitDelay):
		return nil, errors.New("the command ended but its output stayed open")
	case err != nil && cmd.Process == nil: // the error would name the program's path
		return nil, errors.New("the command cannot be started")
	case err != nil:
		return nil, errors.New("the output of the command cannot be read")
	}
	return out.data, nil
}
