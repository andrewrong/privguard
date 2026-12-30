package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorExitCodes(t *testing.T) {
	// covers: A7
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	write(t, c.home, "words/demo.txt", "") // else a hint
	registration := entry("demo", dir, "private")
	c.config(registration)
	r := c.doctor()
	r.want(t, "nothing to say", 0, "0 problems, 0 unknown, 0 hints")
	c.config("")
	c.doctor().want(t, "a hint", 0, "0 problems, 0 unknown, 1 hint")

	write(t, c.src, "broken/.git", "gitdir: gone\n")
	c.doctor().want(t, "unknown and a hint", 4, "0 problems, 1 unknown, 1 hint")
	c.config(registration + entry("again", dir, "public"))
	r = c.doctor()
	r.want(t, "a problem and unknown", 1, "1 problem, 1 unknown")
	r.wantLine(t, "root 1: work", "problem:", "refused", "more than once")

	// The configuration of git cannot be read: that is no clean result.
	c.config("")
	before := c.env
	c.env = append(c.env[:len(c.env):len(c.env)], "GIT_CONFIG_COUNT=none")
	r = c.doctor()
	r.want(t, "git cannot read its configuration", 4)
	r.wantLine(t, "root 1: work", "unknown:", "hooks directory")
	r.wantLine(t, "root 1: work", "unknown:", "user.email")
	c.env = before

	for name, body := range map[string]string{
		"no roots":        "version = 1\n",
		"empty roots":     "version = 1\n[doctor]\nroots = []\n",
		"only exclude":    "version = 1\n[doctor]\nexclude = ['/none']\n",
		"a relative root": "version = 1\n[doctor]\nroots = ['src']\n",
		"a home sign":     "version = 1\n[doctor]\nroots = ['~/src']\n",
		"unknown key":     "version = 1\n[doctor]\nroots = ['/none']\nroot = ['/none']\n",
		"unknown table":   "version = 1\n[doctors]\nroots = ['/none']\n",
	} {
		write(t, c.home, "config.toml", body)
		c.doctor().want(t, name, 2, "not checked", "config.toml")
	}
	c.config("")
	c.doctor("more").want(t, "an argument", 2, "usage")
	c.doctor("--nope").want(t, "an unknown flag", 2, "usage")
	c.doctor("--home", filepath.Join(c.base, "none")).want(t, "no config directory", 2, "no config.toml")
	invoke(t, c.base, "", nil, "doctor").want(t, "no home", 2, "PRIVGUARD_HOME")

	// The other commands read the same file.
	invoke(t, dir, pushLine(t, dir), nil, "check-push", "--home", c.home).want(t, "check-push", 0)
	invoke(t, dir, "hello\n", nil, "check-text", "--home", c.home).want(t, "check-text", 0)
}

func TestDoctorContinuesAfterFailure(t *testing.T) {
	// covers: A6
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	// Broken repositories lie inside of a good one, which git would take for
	// them, and before and after another good one.
	c.project("m outer")
	write(t, c.src, "m outer/broken/.git/HEAD", "nonsense\n")
	write(t, c.src, "a gone/.git", "gitdir: gone\n")
	write(t, c.src, "z empty/.git/config", "")
	damaged := c.project("n damaged")
	write(t, damaged, ".git/refs/heads/main", strings.Repeat("1", 40)+"\n")
	c.project("o last")
	r := c.doctor()
	r.want(t, "broken repositories", 4)
	for _, title := range []string{"root 1: a gone", "root 1: m outer/broken", "root 1: z empty"} {
		r.wantLine(t, title, "unknown:", "not a git repository")
	}
	for _, title := range []string{"root 1: m outer", "root 1: n damaged", "root 1: o last"} {
		r.wantLine(t, title, checked)
	}
	r.wantLine(t, "root 1: n damaged", "unknown:", "commits")
	r.wantNone(t, "root 1: o last", "unknown")

	// A root that is not there and a directory that cannot be read.
	for _, name := range []string{"a gone", "m outer/broken", "n damaged", "z empty"} {
		if err := os.RemoveAll(filepath.Join(c.src, name)); err != nil {
			t.Fatal(err)
		}
	}
	c.doctor().want(t, "without them", 0)
	write(t, c.home, "config.toml", "version = 1\n[doctor]\nroots = ['''"+filepath.Join(c.base, "none")+"''', '''"+c.src+"''']\n")
	r = c.doctor()
	r.want(t, "a missing root", 4)
	r.wantLine(t, "root 1: .", "unknown:", "does not exist")
	r.wantLine(t, "root 2: o last", checked)

	if os.Getuid() == 0 {
		t.Skip("every directory can be read by this user")
	}
	c.config("")
	closed := filepath.Join(c.src, "closed")
	if err := os.Mkdir(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) // so that it can be removed
	r = c.doctor()
	r.want(t, "a closed directory", 4)
	r.wantLine(t, "root 1: closed", "unknown:", "cannot be read")
	r.wantLine(t, "root 1: o last", checked)
}
