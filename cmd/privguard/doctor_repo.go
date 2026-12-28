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

// global is what is said about the hooks when there is no repository to ask:
// those of the directory the global setting names.
func (e examination) global(ctx context.Context) section {
	s := section{title: "global hooks", global: true}
	// GIT_DIR names no repository, so none has a say.
	out, err := place{dir: e.dir, gitDir: os.DevNull}.git(ctx, e.userGitEnv(),
		"config", "--type=path", "-z", "--get", "core.hooksPath")
	dir := strings.TrimSuffix(out, "\x00")
	switch {
	case errors.Is(err, errNothing):
		s.remarks = append(s.remarks, remark{level: problem, unprotected: true,
			text: "the global setting core.hooksPath is not set; fix: " + repair(hooks.Missing)})
	case err != nil:
		s.add(unknown, "the global setting core.hooksPath cannot be read: %v", err)
	case !filepath.IsAbs(dir):
		s.add(unknown, "the global setting core.hooksPath is relative, so the directory depends on the repository")
	default:
		s.remarks, _ = e.directory(dir)
	}
	return s
}

// hooks is what was found out about the hooks of the first place, and what
// differs of that in each other place.
func (e examination) hooks(ctx context.Context, places []place) []remark {
	first := e.hook(ctx, places[0])
	out := slices.Clone(first)
	for _, p := range places[1:] {
		for _, own := range e.hook(ctx, p) {
			if !slices.Contains(first, own) {
				own.text = "in " + p.name + ": " + own.text
				out = append(out, own)
			}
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

// hook says whether git runs the check when something is pushed from p, the
// first remark, and what else is wrong with the hooks directory.
func (e examination) hook(ctx context.Context, p place) []remark {
	dir, err := p.git(ctx, e.userGitEnv(), "rev-parse", "--git-path", "hooks")
	if err != nil {
		return []remark{{level: unknown, text: "the hooks directory git uses cannot be found out: " + err.Error()}}
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(p.dir, dir)
	}
	found, fault := e.directory(dir)
	if found[0].unprotected {
		found[0] = e.overridden(ctx, p, found[0], fault)
	}
	return found
}

// overridden tells of found, when the hooks directory of p is named by the
// repository itself, which setting goes before the global one and how to take
// it away. The directory is not printed.
func (e examination) overridden(ctx context.Context, p place, found remark, fault hooks.Fault) remark {
	out, err := p.git(ctx, e.userGitEnv(), "config", "--show-scope", "-z", "--get", "core.hooksPath")
	if err != nil { // not set; the finding stands without the reason
		return found
	}
	var level, unset string
	switch scope, _, _ := strings.Cut(out, "\x00"); scope {
	case "local":
		level, unset = "repository", "git config --unset core.hooksPath"
	case "worktree":
		level, unset = "worktree", "git config --worktree --unset core.hooksPath"
	default:
		return found
	}
	found.text = fmt.Sprintf("the %s setting core.hooksPath goes before the global one, and %s; "+
		"fix: see it with git config --show-origin core.hooksPath and remove it with %s", level, fault, unset)
	return found
}

// directory is prePush of dir, followed by the hooks that are lost there when
// its pre-push is one of privguard.
func (e examination) directory(dir string) ([]remark, hooks.Fault) {
	check, fault := e.prePush(dir)
	out := []remark{check}
	if check.level == unknown || fault == hooks.Missing || fault == hooks.Foreign {
		return out, fault
	}
	if lost := hooks.LostForwarders(dir); len(lost) > 0 {
		out = append(out, remark{level: problem, text: fmt.Sprintf(
			"these installed hooks are missing or not executable, so those of the repository do not run: %s; "+
				"fix: run privguard install again", strings.Join(lost, ", "))})
	}
	return out, fault
}

// prePush says whether the pre-push of the hooks directory dir runs the check
// with the config directory of this run, and names the fault of one that does
// not.
func (e examination) prePush(dir string) (remark, hooks.Fault) {
	check, err := hooks.Inspect(dir)
	var fault hooks.Fault
	switch {
	case errors.As(err, &fault) && fault == hooks.Changed:
		return remark{level: problem, text: fault.Error() +
			": the repository may not be protected; run privguard install again to repair it"}, fault
	case errors.As(err, &fault):
		return remark{level: problem, text: fault.Error() + "; fix: " + repair(fault), unprotected: true}, fault
	case err != nil:
		return remark{level: unknown, text: "whether pushes are checked: " + err.Error()}, ""
	}
	return e.judge(check), ""
}

// judge says whether what a generated pre-push runs does the check of this run.
func (e examination) judge(check hooks.Check) remark {
	switch {
	case !hooks.Executable(check.Program):
		return remark{level: problem, text: "every push is refused: the privguard program the pre-push names is missing or not executable"}
	case !isDir(check.Home):
		return remark{level: problem, text: "every push is refused: the config directory the pre-push names is missing"}
	case !sameDir(check.Home, e.home):
		return remark{level: problem, text: "pushes are checked with another config directory than that of this run"}
	}
	return remark{level: fine, text: "every push is checked"}
}

// repair is what to do about a pre-push that git does not run, or that is not
// one of privguard.
func repair(fault hooks.Fault) string {
	switch fault {
	case hooks.NotExecutable:
		return "run privguard install again"
	case hooks.Foreign:
		return "run privguard install with an empty directory as --dir, then the command it prints"
	}
	return "run privguard install, then the command it prints"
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
