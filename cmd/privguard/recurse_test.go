package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNestedPushIsStillChecked: the own pre-push of one repository pushes
// another one. Nothing the outer hook leaves in the environment may exempt it.
func TestNestedPushIsStillChecked(t *testing.T) {
	// covers: A6
	t.Parallel()
	m := newMachine(t)
	m.enable()
	outer, inner := m.repo("outer"), m.repo("inner")
	m.script(filepath.Join(outer, ".git/hooks/pre-push"), "#!/bin/sh\n"+
		"unset $(git rev-parse --local-env-vars)\ncd ../inner && git push origin main\n")
	published := func() string { return m.git(inner+".git", "for-each-ref", "--format=%(objectname)") }

	m.push(outer, "a clean inner push", true)
	clean := m.git(inner, "rev-parse", "HEAD")
	if published() != clean {
		t.Error("the inner push did not arrive")
	}

	m.commit(inner, "b.txt", email+"\n")
	m.commit(outer, "b.txt", "two\n")
	m.push(outer, "an inner push with a finding", false).says(t, "an inner push with a finding", "email [P2]")
	if published() != clean {
		t.Error("the inner push arrived unchecked")
	}
}

// TestInstalledHookDoesNotRecurse: the hooks directory of the repository is the
// installed one, so its "own" hook is the script that is running.
func TestInstalledHookDoesNotRecurse(t *testing.T) {
	// covers: A6
	t.Parallel()
	for name, prepare := range map[string]func(m *machine, own string) error{
		"the directory is a symbolic link": func(m *machine, own string) error {
			return os.Symlink(m.dist, own)
		},
		"the hooks are symbolic links": func(m *machine, own string) error {
			if err := os.Mkdir(own, 0o700); err != nil {
				return err
			}
			for _, hook := range installedHooks {
				if err := os.Symlink(filepath.Join(m.dist, hook), filepath.Join(own, hook)); err != nil {
					return err
				}
			}
			return nil
		},
		"installed into the repository": func(m *machine, own string) error {
			m.dist = own
			m.enable()
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t)
			m.enable()
			repo := m.repo("work")
			own := filepath.Join(repo, ".git/hooks")
			if err := os.RemoveAll(own); err != nil {
				t.Fatal(err)
			}
			if err := prepare(m, own); err != nil {
				t.Fatal(err)
			}
			// From here on the program counts its runs, and ends a recursion.
			if err := os.Rename(m.program, m.program+".real"); err != nil {
				t.Fatal(err)
			}
			m.script(m.program, "#!/bin/sh\n"+
				"echo run >>\"$HOME/calls\"\n[ \"$(wc -l <\"$HOME/calls\")\" -le 1 ] || exit 2\n"+
				"exec \"$0.real\" \"$@\"\n")
			checkedOnce := func(what string) {
				t.Helper()
				calls := filepath.Join(m.base, "calls")
				if got, err := os.ReadFile(calls); err != nil || string(got) != "run\n" {
					t.Errorf("%s: the check ran %q, want once (%v)", what, got, err)
				}
				if err := os.Remove(calls); err != nil {
					t.Fatal(err)
				}
			}

			m.commit(repo, "b.txt", "two\n")
			m.push(repo, "a clean commit", true)
			checkedOnce("a clean commit")
			m.commit(repo, "c.txt", email+"\n")
			m.push(repo, "a finding", false).says(t, "a finding", "email [P2]")
			checkedOnce("a finding")
		})
	}
}
