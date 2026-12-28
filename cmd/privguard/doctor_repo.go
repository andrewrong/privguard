package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/internal/hooks"
)

func (e examination) repository(ctx context.Context, r repository) section {
	s := section{title: r.places[0].name}
	if r.err != nil {
		s.add(unknown, "%v", r.err)
		return s
	}
	entries := e.registered[r.common]
	switch {
	case len(entries) == 0:
		s.add(hint, "it is not registered in config.toml, so it is judged as public")
	case len(entries) > 1:
		s.add(problem, "every push is refused: config.toml names the repository more than once")
	default:
		s.add(fine, "registered, judged as %s", entries[0].Visibility)
	}
	if len(r.places) > 1 {
		s.add(fine, "found in %d directories, its work trees included", len(r.places))
	}
	s.remarks = append(s.remarks, e.hooks(ctx, r.places)...)
	if own := ownHooks(r.common); len(own) > 0 {
		s.add(hint, "these hooks of the repository do not run while the installed ones are enabled: %s", strings.Join(own, ", "))
	}
	s.remarks = append(s.remarks, e.words(entries)...)
	s.remarks = append(s.remarks, e.identity(ctx, r.places, len(entries) > 0)...)
	s.remarks = append(s.remarks, e.forecast(ctx, r.places[0], len(entries) > 0)...)
	return s
}

// hooks is the result of the first place, and that of each other place that has
// another one.
func (e examination) hooks(ctx context.Context, places []place) []remark {
	first := e.hook(ctx, places[0])
	out := []remark{first}
	for _, p := range places[1:] {
		if own := e.hook(ctx, p); own != first {
			out = append(out, remark{own.level, "in " + p.name + ": " + own.text})
		}
	}
	return out
}

// ownHooks lists the hooks in the repository's own directory that the installed
// ones do not pass on to.
func ownHooks(common string) []string {
	return slices.DeleteFunc(hooks.NotInstalled(), func(name string) bool {
		info, err := os.Stat(filepath.Join(common, "hooks", name))
		return err != nil || info.IsDir()
	})
}

// hook says whether git runs the check when something is pushed from p.
func (e examination) hook(ctx context.Context, p place) remark {
	dir, err := p.git(ctx, e.userGitEnv(), "rev-parse", "--git-path", "hooks")
	if err != nil {
		return remark{unknown, "the hooks directory git uses cannot be found out: " + err.Error()}
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(p.dir, dir)
	}
	return e.prePush(dir)
}

// prePush says whether the pre-push of the hooks directory dir runs the check
// with the config directory of this run.
func (e examination) prePush(dir string) remark {
	check, err := hooks.Inspect(dir)
	var fault hooks.Fault
	switch {
	case errors.As(err, &fault):
		return remark{problem, "pushes are not checked: " + fault.Error()}
	case err != nil:
		return remark{unknown, "whether pushes are checked: " + err.Error()}
	case !hooks.Executable(check.Program):
		return remark{problem, "every push is refused: the privguard program the pre-push names is missing or not executable"}
	case !isDir(check.Home):
		return remark{problem, "every push is refused: the config directory the pre-push names is missing"}
	case !sameDir(check.Home, e.home):
		return remark{problem, "pushes are checked with another config directory than that of this run"}
	}
	return remark{fine, "every push is checked"}
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// errNothing is the error of a git command that ended with 1: for some that is
// the way to say that what was asked for does not exist.
var errNothing = errors.New("git ended with status 1")

// git is what a git command that only reads prints about p. It takes no lock
// and fetches nothing.
func (p place) git(ctx context.Context, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = p.dir
	cmd.Env = append([]string{"GIT_DIR=" + p.gitDir, "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1"}, env...)
	raw, err := cmd.Output()
	var exited *exec.ExitError
	switch {
	case errors.As(err, &exited) && exited.ExitCode() == 1:
		return "", fmt.Errorf("git %s: %w", args[0], errNothing)
	case err != nil:
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSuffix(string(raw), "\n"), nil
}

// userGitEnv is the environment for asking git what it does for this user: the
// variables that say where its configuration is, and none that names a
// repository.
func (a app) userGitEnv() []string {
	env := []string{"GIT_TERMINAL_PROMPT=0", "LC_ALL=C"}
	for _, name := range []string{"PATH", "HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"} {
		if value := a.getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	count, _ := strconv.Atoi(a.getenv("GIT_CONFIG_COUNT")) // git refuses one that is no number
	for i := range min(count, maxConfigVariables) {
		for _, name := range []string{fmt.Sprintf("GIT_CONFIG_KEY_%d", i), fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)} {
			env = append(env, name+"="+a.getenv(name))
		}
	}
	return env
}

// maxConfigVariables bounds what GIT_CONFIG_COUNT makes privguard read.
const maxConfigVariables = 1000
