package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// ownHook gives the repository a hook of its own. It records its arguments,
// one in brackets each, and its standard input next to the repository, says
// "own <name>" and ends with the status code.
func (m *machine) ownHook(repo, name, code string) {
	m.t.Helper()
	log := `"$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")".` + name
	m.script(filepath.Join(repo, ".git/hooks", name), "#!/bin/sh\n"+
		"for a in \"$@\"; do printf '[%s]' \"$a\"; done >"+log+".args\n"+
		"cat >"+log+".in\necho 'own "+name+"'\nexit "+code+"\n")
}

// ran returns what the hook recorded, and forgets it; ok is false when the
// hook did not run.
func (m *machine) ran(repo, name string) (args, stdin string, ok bool) {
	m.t.Helper()
	read := func(what string) string {
		path := repo + "." + name + "." + what
		content, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return ""
		}
		ok = true
		if err == nil {
			err = os.Remove(path)
		}
		if err != nil {
			m.t.Fatal(err)
		}
		return string(content)
	}
	return read("args"), read("in"), ok
}

// wantRan fails when the hook did not run with these arguments and input.
func (m *machine) wantRan(repo, name, args, stdin string) {
	m.t.Helper()
	gotArgs, gotIn, ok := m.ran(repo, name)
	if !ok || gotArgs != args || gotIn != stdin {
		m.t.Errorf("own %s: ran %v with %q and the input %q; want %q and %q", name, ok, gotArgs, gotIn, args, stdin)
	}
}

func (m *machine) wantNotRun(repo, name string) {
	m.t.Helper()
	if _, _, ok := m.ran(repo, name); ok {
		m.t.Errorf("own %s was run", name)
	}
}

const noID = "0000000000" + "0000000000" + "0000000000" + "0000000000"

func TestInstalledHooksChainRepositoryHooks(t *testing.T) {
	// covers: A2
	t.Parallel()
	m := newMachine(t)
	m.enable()
	repo := m.repo("own hooks")
	remote := repo + ".git"

	for _, name := range []string{"pre-commit", "commit-msg", "post-rewrite", "pre-push"} {
		m.ownHook(repo, name, "0")
	}
	first := m.git(repo, "rev-parse", "HEAD")
	m.commit(repo, "b.txt", "two\n")
	m.wantRan(repo, "pre-commit", "", "")
	m.wantRan(repo, "commit-msg", "[.git/COMMIT_EDITMSG]", "")
	second := m.git(repo, "rev-parse", "HEAD")
	m.git(repo, "commit", "-q", "--amend", "-m", "again")
	amended := m.git(repo, "rev-parse", "HEAD")
	m.wantRan(repo, "post-rewrite", "[amend]", second+" "+amended+"\n")

	m.git(repo, "branch", "side", first)
	if r := m.run(repo, "git", "push", "origin", "main", "side"); r.code != 0 {
		t.Errorf("two branches: exit %d\n%s%s", r.code, r.out, r.err)
	}
	m.wantRan(repo, "pre-push", "[origin]["+remote+"]",
		"refs/heads/main "+amended+" refs/heads/main "+noID+"\n"+
			"refs/heads/side "+first+" refs/heads/side "+noID+"\n")

	// A finding refuses before the own hook is asked.
	m.commit(repo, "c.txt", email+"\n")
	m.push(repo, "a finding", false).says(t, "a finding", "email [P2]")
	m.wantNotRun(repo, "pre-push")
	m.git(repo, "reset", "-q", "--hard", "HEAD~1")

	m.commit(repo, "d.txt", "three\n")
	m.ownHook(repo, "pre-push", "7")
	m.push(repo, "the own pre-push refuses", false).says(t, "the own pre-push refuses", "own pre-push")

	// The status, the output and odd arguments pass through a forwarding hook.
	for _, name := range []string{"pre-commit", "commit-msg"} {
		m.ran(repo, name)
		m.ownHook(repo, name, "7")
		r := m.run(repo, filepath.Join(m.dist, name), "a  b", "", "it's * \\n")
		if r.code != 7 || r.out != "own "+name+"\n" {
			t.Errorf("%s: exit %d and the output %q, want 7 and that of the own hook", name, r.code, r.out)
		}
		m.wantRan(repo, name, "[a  b][][it's * \\n]", "")
		write(t, repo, "e.txt", name+"\n")
		m.git(repo, "add", "-A")
		if r := m.run(repo, "git", "commit", "-q", "-m", "work"); r.code == 0 {
			t.Errorf("the commit went through although the own %s refused", name)
		}
		m.ownHook(repo, name, "0")
	}

	// git does not run a hook that is not executable either.
	for _, name := range []string{"pre-push", "pre-commit"} {
		m.ownHook(repo, name, "7")
		m.ran(repo, name)
		if err := os.Chmod(filepath.Join(repo, ".git/hooks", name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m.git(repo, "commit", "-q", "-m", "work")
	m.push(repo, "own hooks that are not executable", true)
	m.wantNotRun(repo, "pre-push")
	m.wantNotRun(repo, "pre-commit")
}

func TestInstalledHooksFromLinkedWorktree(t *testing.T) {
	// covers: A2
	t.Parallel()
	m := newMachine(t)
	m.enable()
	repo := m.repo("main tree")
	tree := filepath.Join(m.base, "linked tree")
	m.git(repo, "worktree", "add", "-q", "-b", "side", tree)
	for _, name := range []string{"pre-commit", "commit-msg", "pre-push"} {
		m.ownHook(repo, name, "0")
	}

	m.commit(tree, "b.txt", "two\n")
	m.wantRan(repo, "pre-commit", "", "")
	if _, _, ok := m.ran(repo, "commit-msg"); !ok {
		t.Error("own commit-msg did not run")
	}
	m.push(tree, "a clean commit", true)
	m.wantRan(repo, "pre-push", "[origin]["+repo+".git]",
		"refs/heads/side "+m.git(tree, "rev-parse", "HEAD")+" refs/heads/side "+noID+"\n")

	m.commit(tree, "c.txt", email+"\n")
	m.push(tree, "a finding", false).says(t, "a finding", "email [P2]")
	m.git(tree, "reset", "-q", "--hard", "HEAD~1")

	m.commit(tree, "d.txt", "three\n")
	m.ownHook(repo, "pre-push", "7")
	m.push(tree, "the own pre-push refuses", false)
}
