package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestInstalledHookFailsClosed: without a check nothing is pushed, and the
// owner is told why and what to do; committing goes on.
func TestInstalledHookFailsClosed(t *testing.T) {
	// covers: A3
	t.Parallel()
	m := newMachine(t)
	m.enable()
	repo := m.repo("work")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	aside := m.program + ".aside"
	config := filepath.Join(m.home, "config.toml")
	restore := func() {
		_ = os.Remove(m.program)
		must(os.Rename(aside, m.program))
	}
	// replaced puts a script in the place of the program.
	replaced := func(script string) func() {
		return func() {
			must(os.Rename(m.program, aside))
			m.script(m.program, "#!/bin/sh\n"+script+"\n")
		}
	}
	env := m.env

	for _, c := range []struct {
		name          string
		disturb, mend func()
		says          []string
	}{
		{"the program was moved", func() { must(os.Rename(m.program, aside)) }, restore,
			[]string{"program is missing or not executable", m.program, "privguard install"}},
		{"the program is not executable", func() { must(os.Chmod(m.program, 0o600)) },
			func() { must(os.Chmod(m.program, 0o700)) },
			[]string{"program is missing or not executable", m.program, "privguard install"}},
		{"the program is killed", replaced("kill -KILL $$"), restore, []string{"status 137", "privguard install"}},
		{"the program ends with another status", replaced("exit 3"), restore, []string{"status 3", "privguard install"}},
		{"the config cannot be read", func() { must(os.Rename(config, config+".aside")) },
			func() { must(os.Rename(config+".aside", config)) },
			[]string{"no config.toml", "check could not be done", m.home}},
		{"no temporary file", func() { m.env = append(env[:len(env):len(env)], "TMPDIR="+m.base+"/none") },
			func() { m.env = env }, []string{"temporary file", "TMPDIR"}},
	} {
		c.disturb()
		m.commit(repo, "b.txt", c.name+"\n") // it fails the test when the commit is refused
		m.push(repo, c.name, false).says(t, c.name, append(c.says, "push refused")...)
		c.mend()
	}
	m.push(repo, "everything mended", true)
}
