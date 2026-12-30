package main

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/andrewrong/privguard/internal/testrepo"
)

// The hooks install writes: pre-push, and those that only pass on.
var installedHooks = []string{
	"applypatch-msg", "commit-msg", "p4-changelist", "p4-post-changelist", "p4-pre-submit",
	"p4-prepare-changelist", "post-applypatch", "post-checkout", "post-commit", "post-merge",
	"post-receive", "post-rewrite", "post-update", "pre-applypatch", "pre-auto-gc", "pre-commit",
	"pre-merge-commit", "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg",
	"sendemail-validate", "update",
}

// machine is an invented account: a home with a global git configuration, a
// config directory, the built program and the directory of the hooks. Its paths
// hold a space and a quote. Nothing of the real account reaches its processes.
type machine struct {
	t                              *testing.T
	base, program, home, dist, tmp string
	env                            []string
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	base := filepath.Join(t.TempDir(), "it's a home")
	m := &machine{t: t, base: base, program: filepath.Join(base, "bin", "privguard"),
		home: filepath.Join(base, "config"), dist: filepath.Join(base, "hooks"), tmp: filepath.Join(base, "tmp")}
	m.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + base, "TMPDIR=" + m.tmp, "LC_ALL=C",
		"GIT_CONFIG_GLOBAL=" + filepath.Join(base, "gitconfig"), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=" + noreply, "GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=" + noreply}
	write(t, base, "gitconfig", testrepo.NoMaintenance)
	if err := os.Mkdir(m.tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, m.home, "config.toml", "version = 1\n")
	write(t, m.home, "words/global.txt", word+"\n")
	// A child process copies the program, as for script.
	if r := m.run(base, "sh", "-c", `mkdir -p "$(dirname "$2")" && cp "$1" "$2"`, "sh", builtProgram(t), m.program); r.code != 0 {
		t.Fatalf("copy the program: %s", r.err)
	}
	return m
}

// builds counts the compilations of privguard by the tests.
var builds atomic.Int64

// buildOnce compiles privguard for the whole test process, beside the
// templates, with which it is removed.
var buildOnce = sync.OnceValues(func() (string, error) {
	bin := filepath.Join(repos.Dir(), "privguard")
	builds.Add(1)
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		return "", fmt.Errorf("go build: %w\n%s", err, out)
	}
	return bin, nil
})

// builtProgram is the privguard executable of the tests. It is not to be
// changed: a test that replaces or changes the program takes a copy.
func builtProgram(t *testing.T) string {
	t.Helper()
	bin, err := buildOnce()
	if err != nil {
		t.Fatal(err)
	}
	return bin
}

// run starts a program in dir with the environment of the machine.
func (m *machine) run(dir, name string, args ...string) result {
	m.t.Helper()
	var out, errs strings.Builder
	cmd := exec.Command(name, args...)
	if name == "git" {
		cmd = repos.Command(dir, m.env, args...)
	}
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, m.env, &out, &errs
	err := cmd.Run()
	var exited *exec.ExitError
	if err != nil && !errors.As(err, &exited) {
		m.t.Fatalf("%s: %v", name, err)
	}
	return result{cmd.ProcessState.ExitCode(), out.String(), errs.String()}
}

func (m *machine) script(path, body string) {
	m.t.Helper()
	script(m.t, path, body)
}

// script makes the executable file path. A child process writes it: a file this
// process has open for writing could be inherited by a process that another test
// starts, and cannot be executed as long ("text file busy").
func script(t *testing.T, path, body string) {
	t.Helper()
	draft := path + ".draft"
	write(t, filepath.Dir(draft), filepath.Base(draft), body)
	if out, err := exec.Command("sh", "-c", `cp "$1" "$2" && chmod 700 "$2" && rm "$1"`, "sh", draft, path).CombinedOutput(); err != nil {
		t.Fatalf("make %s: %v\n%s", path, err, out)
	}
}

func (m *machine) install() result {
	m.t.Helper()
	return m.run(m.base, m.program, "install", "--dir", m.dist, "--home", m.home)
}

// files is the mode and the content of every file in dir, by name.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		found[e.Name()] = info.Mode().String() + "\n" + string(content)
	}
	return found
}

func TestInstallIsIdempotent(t *testing.T) {
	// covers: A4
	t.Parallel()
	m := newMachine(t)
	m.install().want(t, "first", 0)
	first := files(t, m.dist)
	if got := slices.Sorted(maps.Keys(first)); !slices.Equal(got, installedHooks) {
		t.Errorf("installed %v, want %v", got, installedHooks)
	}
	for name, f := range first {
		if !strings.HasPrefix(f, "-rwxr-xr-x\n#!/bin/sh\n") {
			t.Errorf("%s is no executable script:\n%s", name, f)
		}
	}
	m.install().want(t, "again", 0)
	if !maps.Equal(files(t, m.dist), first) {
		t.Error("the second install changed the files")
	}

	// A script of an older version, and one that lost its mode.
	old := strings.SplitAfterN(first["pre-commit"], "\n", 4)
	write(t, m.dist, "pre-commit", old[1]+old[2]+"exit 1\n")
	if err := os.Chmod(filepath.Join(m.dist, "update"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.install().want(t, "update", 0)
	if !maps.Equal(files(t, m.dist), first) {
		t.Error("install did not bring the older scripts up to date")
	}
}

func TestInstallRefusesForeignFile(t *testing.T) {
	// covers: A4
	t.Parallel()
	m := newMachine(t)
	for name, place := range map[string]func(path string) error{
		"a script": func(path string) error { return os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o700) },
		"a script that mentions install": func(path string) error {
			return os.WriteFile(path, []byte("#!/bin/sh\n# My own.\n# Generated by \"privguard install\".\n"), 0o700)
		},
		"an empty file":   func(path string) error { return os.WriteFile(path, nil, 0o600) },
		"a directory":     func(path string) error { return os.Mkdir(path, 0o700) },
		"a symbolic link": func(path string) error { return os.Symlink("none", path) },
	} {
		if err := os.RemoveAll(m.dist); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(m.dist, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(m.dist, "update") // the last one by name
		if err := place(path); err != nil {
			t.Fatal(err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		m.install().want(t, name, 2, "update", "not written by privguard install")
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() {
			t.Errorf("%s: the file was changed: %v", name, err)
		}
		if entries, err := os.ReadDir(m.dist); err != nil || len(entries) != 1 {
			t.Errorf("%s: %d files after a refusal, want the foreign one only (%v)", name, len(entries), err)
		}
	}

	// A file with a name install does not use is none of its business.
	if err := os.Remove(filepath.Join(m.dist, "update")); err != nil {
		t.Fatal(err)
	}
	write(t, m.dist, "README", "mine\n")
	m.install().want(t, "another name", 0)
}

// command is the line of the output that follows the line starting with title.
func (r result) command(t *testing.T, title string) string {
	t.Helper()
	lines := strings.Split(r.out, "\n")
	for i, l := range lines[:len(lines)-1] {
		if strings.HasPrefix(l, title) {
			return strings.TrimSpace(lines[i+1])
		}
	}
	t.Fatalf("no line %q in:\n%s", title, r.out)
	return ""
}

// TestInstallPrintsCommandsOnly runs the printed commands in a shell: they set
// the directory and bring back exactly what was there.
func TestInstallPrintsCommandsOnly(t *testing.T) {
	// covers: A5
	t.Parallel()
	m := newMachine(t)
	config := filepath.Join(m.base, "gitconfig")
	read := func() string {
		t.Helper()
		content, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	hooksPath := func() string {
		return m.run(m.base, "git", "config", "--global", "--get", "core.hooksPath").out
	}
	sh := func(command string) {
		t.Helper()
		if r := m.run(m.base, "sh", "-c", command); r.code != 0 {
			t.Errorf("%s: exit %d\n%s", command, r.code, r.err)
		}
	}
	for _, before := range []string{"", "~/my hooks", "/opt/it's \"$HOME\" \\ hooks"} {
		write(t, m.base, "gitconfig", "[user]\n\tname = somebody\n")
		if before != "" {
			m.git(m.base, "config", "--global", "core.hooksPath", before)
		}
		was, wasPath := read(), hooksPath()
		r := m.install()
		r.want(t, "install with "+before, 0)
		if read() != was {
			t.Errorf("install changed the git configuration to:\n%s", read())
		}
		if replaced := strings.Contains(r.out, "will not run"); replaced != (before != "") {
			t.Errorf("before %q: says that other hooks are replaced: %v\n%s", before, replaced, r.out)
		}
		sh(r.command(t, "Enable"))
		if got := hooksPath(); got != m.dist+"\n" {
			t.Errorf("enabled: core.hooksPath is %q, want %q", got, m.dist)
		}
		undo := r.command(t, "Undo")
		if unset := strings.Contains(undo, "--unset"); unset != (before == "") {
			t.Errorf("before %q: undo is %s", before, undo)
		}

		// Once enabled, the value before is not known any more.
		again := m.install()
		again.want(t, "install when enabled", 0, "already", "first install")
		if undo := again.command(t, "Undo"); !strings.Contains(undo, "--unset") {
			t.Errorf("undo when enabled is %s", undo)
		}

		sh(undo)
		if got := hooksPath(); got != wasPath {
			t.Errorf("undone: core.hooksPath is %q, want %q", got, wasPath)
		}
	}

	// A configuration git cannot read: nothing is written.
	write(t, m.base, "gitconfig", "[core\n")
	if err := os.RemoveAll(m.dist); err != nil {
		t.Fatal(err)
	}
	m.install().want(t, "broken git configuration", 2, "core.hooksPath")
	if _, err := os.Lstat(m.dist); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the directory was made although install failed: %v", err)
	}
}

func TestInstallUsage(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "hooks")
	for _, args := range [][]string{{}, {"--home", "h"}, {"--dir", dir}, {"--dir", dir, "--home", "h", "more"}} {
		invoke(t, t.TempDir(), "", nil, append([]string{"install"}, args...)...).want(t, strings.Join(args, " "), 2)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused install made the directory: %v", err)
	}
}

func TestInstallExplainsPreCommit(t *testing.T) {
	// covers: A5
	t.Parallel()
	m := newMachine(t)
	explains := func(name string) {
		t.Helper()
		r := m.install()
		r.want(t, name, 0, "already installed keep running",
			"\n    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0= pre-commit install\n",
			"do not unset the global core.hooksPath", "pre-commit uninstall")
	}
	explains("not enabled yet")
	m.git(m.base, "config", "--global", "core.hooksPath", m.dist)
	explains("enabled")
}
