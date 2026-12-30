package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andrewrong/privguard/internal/testrepo"
)

// checkup is a machine whose config directory names src as the root to scan.
type checkup struct {
	*machine
	src  string
	made int // commits, see commitAs
	// registrations are the entries onGitHub wrote.
	registrations string
	// github answers the requests; no test reaches the network.
	github *hub
	// timeout is the limit a request runs under.
	timeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)
}

func newCheckup(t *testing.T) *checkup {
	t.Helper()
	m := newMachine(t)
	c := &checkup{machine: m, src: filepath.Join(m.base, "src"), github: newHub(t), timeout: noDeadline}
	if err := os.Mkdir(c.src, 0o700); err != nil {
		t.Fatal(err)
	}
	m.git(m.base, "config", "--global", "user.email", noreply)
	c.config("")
	return c
}

// config writes config.toml with src as the only root, followed by more.
func (c *checkup) config(more string) {
	c.t.Helper()
	write(c.t, c.home, "config.toml", fmt.Sprintf("version = 1\n[doctor]\nroots = [%q]\n", c.src)+more)
}

// entry is a [[repo]] for the repository at dir.
func entry(name, dir, visibility string) string {
	return fmt.Sprintf("[[repo]]\nname = %q\npath = %q\nvisibility = %q\n", name, dir, visibility)
}

// project makes a repository under src whose one commit is on its remote,
// which lies outside of src.
func (c *checkup) project(name string) string {
	c.t.Helper()
	dir, remote := filepath.Join(c.src, name), filepath.Join(c.base, "remotes", name+".git")
	repos.Copy(c.t, "pushed", func(dirs map[string]string) {
		git(c.t, dirs["work"], "init", "-q", "-b", "main")
		git(c.t, dirs["remote"], "init", "-q", "--bare")
		git(c.t, dirs["work"], "remote", "add", "origin", dirs["remote"])
		commit(c.t, dirs["work"], "a.txt", "one\n")
		git(c.t, dirs["work"], "push", "-q", "--no-verify", "origin", "main")
	}, testrepo.Part{Name: "work", To: dir}, testrepo.Part{Name: "remote", To: remote})
	return dir
}

// doctor runs the command in this process, with the variables of the machine.
func (c *checkup) doctor(args ...string) result {
	c.t.Helper()
	env := map[string]string{}
	for _, v := range c.env {
		name, value, _ := strings.Cut(v, "=")
		env[name] = value
	}
	var out, errs strings.Builder
	code := run(app{dir: c.base, stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
		getenv: func(k string) string { return env[k] }, now: func() time.Time { return refreshedAt },
		withTimeout: c.timeout, transport: c.github}, append([]string{"doctor", "--home", c.home}, args...))
	return result{code, out.String(), errs.String()}
}

// titles are the lines of the output that are not indented, the total left out.
func (r result) titles() []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(r.out, "\n"), "\n") {
		if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "privguard doctor: ") {
			out = append(out, l)
		}
	}
	return out
}

// section is the indented lines after the line title.
func (r result) section(t *testing.T, title string) string {
	t.Helper()
	lines := strings.Split(r.out, "\n")
	at := slices.Index(lines, title)
	if at < 0 {
		t.Fatalf("no section %q in:\n%s%s", title, r.out, r.err)
	}
	end := at + 1
	for end < len(lines) && strings.HasPrefix(lines[end], " ") {
		end++
	}
	return strings.Join(lines[at+1:end], "\n")
}

// wantLine fails when no line of the section title has every one of texts.
func (r result) wantLine(t *testing.T, title string, texts ...string) {
	t.Helper()
	section := r.section(t, title)
	for _, l := range strings.Split(section, "\n") {
		if !slices.ContainsFunc(texts, func(s string) bool { return !strings.Contains(l, s) }) {
			return
		}
	}
	t.Errorf("%s: no line with %q in:\n%s", title, texts, section)
}

// wantNone fails when the section title has the text.
func (r result) wantNone(t *testing.T, title, text string) {
	t.Helper()
	if section := r.section(t, title); strings.Contains(section, text) {
		t.Errorf("%s: %q is in:\n%s", title, text, section)
	}
}

const checked = "ok: every push is checked"

func TestDoctorHookEffective(t *testing.T) {
	// covers: A1
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.config(entry("demo", dir, "private"))
	c.project("other")
	c.git(c.base, "init", "-q", "--bare", filepath.Join(c.src, "bare.git"))

	r := c.doctor()
	r.want(t, "enabled", 0)
	for _, title := range []string{"root 1: work", "root 1: other", "root 1: bare.git"} {
		r.wantLine(t, title, checked)
	}
	r.wantLine(t, "root 1: work", "registered", "private")
	r.wantLine(t, "root 1: other", "hint:", "not registered", "public")

	// The variables of a hook name another repository; doctor is not misled.
	c.env = append(c.env, "GIT_DIR="+filepath.Join(c.base, "none"), "GIT_WORK_TREE="+c.base)
	r = c.doctor()
	r.want(t, "started with GIT_DIR", 0)
	r.wantLine(t, "root 1: work", checked)
}

func TestDoctorHookNotEffective(t *testing.T) {
	// covers: A1
	t.Parallel()
	c := newCheckup(t)
	const work, other = "root 1: work", "root 1: other"
	dir := c.project("work")
	c.project("other")
	r := c.doctor()
	r.want(t, "not enabled", 1)
	r.wantLine(t, work, "problem:", "NOT PROTECTED", "no pre-push")

	c.enable()
	own := filepath.Join(c.base, "own hooks")
	c.git(dir, "config", "core.hooksPath", own)
	r = c.doctor()
	r.want(t, "a local hooksPath", 1)
	r.wantLine(t, work, "problem:", "NOT PROTECTED", "no pre-push")
	r.wantLine(t, other, checked)

	c.script(filepath.Join(own, "pre-push"), "#!/bin/sh\nexit 0\n")
	r = c.doctor()
	r.want(t, "a local hooksPath with a pre-push", 1)
	r.wantLine(t, work, "problem:", "not written by privguard install")
	c.git(dir, "config", "--unset", "core.hooksPath")

	installed, err := os.ReadFile(filepath.Join(c.dist, "pre-push"))
	if err != nil {
		t.Fatal(err)
	}
	hook := func(name, body string, texts ...string) {
		t.Helper()
		c.script(filepath.Join(c.dist, "pre-push"), body)
		r := c.doctor()
		r.want(t, name, 1)
		r.wantLine(t, other, append([]string{"problem:"}, texts...)...)
		r.wantNone(t, other, checked)
	}
	text := string(installed)
	hook("a line is added", text+"exit 0\n", "changed")
	hook("a line is changed", strings.Replace(text, "cat >", "true >", 1), "changed")
	hook("a command after the program", strings.Replace(text, "\nhome=", "; exit 0\nhome=", 1), "changed")
	hook("cut off", text[:60], "changed")
	hook("another program", strings.Replace(text, "/bin/privguard", "/bin/gone", 1), "refused", "program")
	hook("another config directory", strings.Replace(text, "/config'", "/gone'", 1), "refused", "config directory")
	write(t, c.base, "second/config.toml", "version = 1\n")
	hook("a second config directory", strings.Replace(text, "/config'", "/second'", 1), "another config directory")

	c.script(filepath.Join(c.dist, "pre-push"), text)
	c.doctor().want(t, "as installed", 0)
	for _, path := range []string{c.program, filepath.Join(c.dist, "pre-push")} {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		r := c.doctor()
		r.want(t, "not executable: "+filepath.Base(path), 1)
		r.wantLine(t, other, "problem:", "not executable")
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDoctorHookNotEffectiveOfRepository(t *testing.T) {
	// covers: A1
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.project("other")
	const work = "root 1: work"
	names := []string{"post-index-change", "proc-receive", "push-to-checkout", "receive-report", "reference-transaction"}
	for _, name := range append([]string{"pre-commit", "pre-push", "reference-transaction.sample"}, names...) {
		write(t, dir, ".git/hooks/"+name, "#!/bin/sh\nexit 0\n")
	}
	r := c.doctor()
	r.want(t, "own hooks", 0)
	r.wantLine(t, work, append([]string{"hint:", "do not run"}, names...)...)
	for _, name := range []string{"pre-commit", "pre-push", "sample"} {
		r.wantNone(t, work, name)
	}
	r.wantNone(t, "root 1: other", "do not run")
}
