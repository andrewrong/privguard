package hooks_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/hooks"
	"github.com/andrewrong/privguard/internal/testrepo"
)

const warning = "pushes are not checked"

// account is an invented user with the installed hooks enabled for one
// repository that has one commit. Its tests do not run in parallel: they write
// scripts and run them, and a process started meanwhile could hold one open
// ("text file busy").
type account struct {
	t                *testing.T
	base, dist, repo string
	env              []string
}

func newAccount(t *testing.T) *account {
	t.Helper()
	base := t.TempDir()
	a := &account{t: t, base: base, dist: filepath.Join(base, "dist"), repo: filepath.Join(base, "work")}
	const noreply = "bot@users.noreply.example"
	a.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + base, "LC_ALL=C",
		"GIT_CONFIG_GLOBAL=" + filepath.Join(base, "gitconfig"), "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=" + noreply, "GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=" + noreply}
	if err := os.WriteFile(filepath.Join(base, "gitconfig"), []byte(testrepo.NoMaintenance), 0o600); err != nil {
		t.Fatal(err)
	}
	check := hooks.Check{Program: filepath.Join(base, "privguard"), Home: filepath.Join(base, "config")}
	if _, err := hooks.Install(a.dist, check); err != nil {
		t.Fatal(err)
	}
	a.must(base, "git", "init", "-q", "-b", "main", a.repo)
	a.must(base, "git", "config", "--global", "core.hooksPath", a.dist)
	a.must(a.repo, "git", "commit", "-q", "--allow-empty", "-m", "first")
	return a
}

// run starts a program in dir and returns its exit code and standard error.
func (a *account) run(dir, name string, args ...string) (int, string) {
	a.t.Helper()
	var errs strings.Builder
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env, cmd.Stderr = dir, a.env, &errs
	var exited *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exited) {
		a.t.Fatalf("%s: %v", name, err)
	}
	return cmd.ProcessState.ExitCode(), errs.String()
}

func (a *account) must(dir, name string, args ...string) {
	a.t.Helper()
	if code, errs := a.run(dir, name, args...); code != 0 {
		a.t.Fatalf("%s %v: exit %d\n%s", name, args, code, errs)
	}
}

// commit makes an empty commit, which has to succeed, and returns what it
// printed on standard error.
func (a *account) commit(args ...string) string {
	a.t.Helper()
	code, errs := a.run(a.repo, "git", append([]string{"commit", "-q", "--allow-empty", "-m", "work"}, args...)...)
	if code != 0 {
		a.t.Fatalf("git commit %v: exit %d\n%s", args, code, errs)
	}
	return errs
}

func (a *account) wantWarning(name string) {
	a.t.Helper()
	// --no-verify skips pre-commit, not post-commit.
	for _, args := range [][]string{nil, {"--no-verify"}} {
		if errs := a.commit(args...); !strings.Contains(errs, warning) || !strings.Contains(errs, "privguard doctor") {
			a.t.Errorf("%s, git commit %v: no warning in %q", name, args, errs)
		}
	}
}

func TestCommitWarnsWhenPrePushIsGone(t *testing.T) {
	// covers: A1
	a := newAccount(t)
	if err := os.Remove(filepath.Join(a.dist, "pre-push")); err != nil {
		t.Fatal(err)
	}
	a.wantWarning("removed")
}

func TestCommitWarnsWhenPrePushIsNotExecutable(t *testing.T) {
	// covers: A1
	a := newAccount(t)
	if err := os.Chmod(filepath.Join(a.dist, "pre-push"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.wantWarning("not executable")
}

// refuse gives the repository a pre-commit of its own that ends with 7.
func (a *account) refuse() {
	a.t.Helper()
	a.ownHook("pre-commit", "#!/bin/sh\nexit 7\n")
}

func (a *account) ownHook(name, body string) {
	a.t.Helper()
	if err := os.WriteFile(filepath.Join(a.repo, ".git", "hooks", name), []byte(body), 0o700); err != nil {
		a.t.Fatal(err)
	}
}

func TestCommitWarningKeepsRepoHookResult(t *testing.T) {
	// covers: A3
	a := newAccount(t)
	a.refuse()
	check := func(name string, warns bool) {
		t.Helper()
		code, errs := a.run(a.repo, "git", "commit", "-q", "--allow-empty", "-m", "work")
		if code == 0 || strings.Contains(errs, warning) != warns {
			t.Errorf("%s: git commit: exit %d, want a refusal, warning %v: %q", name, code, warns, errs)
		}
		code, errs = a.run(a.repo, filepath.Join(a.dist, "pre-commit"))
		if code != 7 || strings.Contains(errs, warning) != warns {
			t.Errorf("%s: pre-commit: exit %d, want 7, warning %v: %q", name, code, warns, errs)
		}
	}
	check("protected", false)
	if err := os.Remove(filepath.Join(a.dist, "pre-push")); err != nil {
		t.Fatal(err)
	}
	check("unprotected", true)
}

func TestCommitIsQuietWhenProtected(t *testing.T) {
	a := newAccount(t)
	for _, args := range [][]string{nil, {"--no-verify"}} {
		if errs := a.commit(args...); errs != "" {
			t.Errorf("git commit %v: printed %q", args, errs)
		}
	}
}

// The override that install names for "pre-commit install", which refuses to
// run while core.hooksPath is set.
func TestHookInstalledWithOverrideRunsThroughForwarder(t *testing.T) {
	a := newAccount(t)
	config := filepath.Join(a.base, "gitconfig")
	before, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	normal := a.env
	a.env = append(a.env[:len(a.env):len(a.env)],
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.hooksPath", "GIT_CONFIG_VALUE_0=")
	a.must(a.repo, "sh", "-c", `test -z "$(git config core.hooksPath)"`)
	a.ownHook("pre-commit", "#!/bin/sh\necho own hook ran >&2\n")
	a.env = normal

	if errs := a.commit(); errs != "own hook ran\n" {
		t.Errorf("the commit printed %q", errs)
	}
	if after, err := os.ReadFile(config); err != nil || string(after) != string(before) {
		t.Errorf("the global git configuration changed (%v):\n%s", err, after)
	}
}
