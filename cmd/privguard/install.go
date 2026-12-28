package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/andrewrong/privguard/internal/hooks"
)

// install writes the hooks that check every push of this user. It changes no
// git configuration: the owner runs the command it prints.
func (a app) install(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "directory of the hooks")
	home := flags.String("home", "", "config directory")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *dir == "" {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	if err := a.runInstall(ctx, *dir, *home); err != nil {
		fmt.Fprintf(a.stderr, "privguard install: not installed: %v\n", err)
		return exitError
	}
	return exitClean
}

func (a app) runInstall(ctx context.Context, dir, home string) error {
	if home == "" {
		return errors.New("no config directory: pass --home or set " + homeEnv)
	}
	program, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find the privguard program: %w", err)
	}
	before, err := a.hooksPath(ctx)
	if err != nil {
		return err
	}
	dir = a.abs(dir)
	count, err := hooks.Install(dir, hooks.Check{Program: a.abs(program), Home: a.abs(home)})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "privguard install: %d hooks are up to date in %s\n", count, dir)
	fmt.Fprint(a.stdout, before.commands(dir))
	fmt.Fprint(a.stdout, preCommitHelp)
	return nil
}

// preCommitHelp is about the pre-commit tool, which refuses to install while
// core.hooksPath is set.
const preCommitHelp = "The pre-commit tool: hooks it has already installed keep running. To install new ones, run in the repository:\n" +
	"    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0= pre-commit install\n" +
	"This changes the setting for that one command only; do not unset the global core.hooksPath as pre-commit suggests.\n" +
	"To undo it, run pre-commit uninstall, with or without the same prefix.\n"

// globalHooksPath is core.hooksPath of the global git configuration.
type globalHooksPath struct {
	set   bool
	value string // as it is written there
	path  string // with "~" replaced
}

// hooksPath reads the setting, with the environment of the run: it is about
// the configuration git uses for this user.
func (a app) hooksPath(ctx context.Context) (globalHooksPath, error) {
	get := func(kind ...string) (string, bool, error) {
		args := append([]string{"config", "--global", "-z"}, kind...)
		cmd := exec.CommandContext(ctx, "git", append(args, "--get", "core.hooksPath")...)
		cmd.Dir = a.dir
		out, err := cmd.Output()
		var exited *exec.ExitError
		if errors.As(err, &exited) && exited.ExitCode() == 1 { // not set
			return "", false, nil
		}
		if err != nil {
			return "", false, fmt.Errorf("read the global git setting core.hooksPath: %w", err)
		}
		return strings.TrimSuffix(string(out), "\x00"), true, nil
	}
	value, set, err := get()
	if err != nil || !set {
		return globalHooksPath{}, err
	}
	path, _, err := get("--type=path")
	return globalHooksPath{set: true, value: value, path: path}, err
}

// commands is how to make git use dir and how to bring back what was set.
func (h globalHooksPath) commands(dir string) string {
	const setting = "git config --global core.hooksPath "
	enable := "Enable them for every repository of this user:\n    " + setting + hooks.Quote(dir) + "\n"
	unset := "Undo:\n    git config --global --unset core.hooksPath\n"
	switch {
	case !h.set:
		return enable + unset
	case sameDir(h.path, dir):
		return "They are already enabled.\n" + unset +
			"If another directory was set before, the first install printed the command that restores it.\n"
	default:
		return enable + "Undo:\n    " + setting + hooks.Quote(h.value) + "\n" +
			"While they are enabled, the hooks in the directory that is set now will not run: " + h.value + "\n"
	}
}

func sameDir(a, b string) bool {
	one, err := os.Stat(a)
	if err != nil {
		return false
	}
	other, err := os.Stat(b)
	return err == nil && os.SameFile(one, other)
}

// abs is path as seen from the directory of the run.
func (a app) abs(path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(a.dir, path)
}
