package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/testrepo"
)

// git runs a git command that has to succeed.
func (m *machine) git(dir string, args ...string) string {
	m.t.Helper()
	r := m.run(dir, "git", args...)
	if r.code != 0 {
		m.t.Fatalf("git %v: exit %d\n%s%s", args, r.code, r.out, r.err)
	}
	return strings.TrimSpace(r.out)
}

// enable installs the hooks and makes them those of every repository.
func (m *machine) enable() {
	m.t.Helper()
	m.install().want(m.t, "install", 0)
	m.git(m.base, "config", "--global", "core.hooksPath", m.dist)
}

// repo makes a repository with one commit and the empty remote "origin".
func (m *machine) repo(name string) string {
	m.t.Helper()
	dir := filepath.Join(m.base, name)
	// The template is built apart from the machine, whose configuration would
	// otherwise be that of whichever test comes first.
	repos.Copy(m.t, "empty remote", func(dirs map[string]string) {
		git(m.t, dirs["work"], "init", "-q", "-b", "main")
		git(m.t, dirs["remote"], "init", "-q", "--bare")
		git(m.t, dirs["work"], "remote", "add", "origin", dirs["remote"])
		commit(m.t, dirs["work"], "a.txt", "one\n")
	}, testrepo.Part{Name: "work", To: dir}, testrepo.Part{Name: "remote", To: dir + ".git"})
	return dir
}

func (m *machine) commit(dir, name, body string) {
	m.t.Helper()
	write(m.t, dir, name, body)
	m.git(dir, "add", "-A")
	m.git(dir, "commit", "-q", "-m", "work")
}

// push pushes the branch of dir and checks whether it got to the remote; a
// refused push leaves the ref of the remote as it was.
func (m *machine) push(dir, name string, arrives bool) result {
	m.t.Helper()
	branch := m.git(dir, "branch", "--show-current")
	remote := m.git(dir, "remote", "get-url", "origin")
	tip := func() string {
		return m.git(remote, "for-each-ref", "--format=%(objectname)", "refs/heads/"+branch)
	}
	before := tip()
	r := m.run(dir, "git", "push", "origin", branch)
	want := before
	if arrives {
		want = m.git(dir, "rev-parse", "HEAD")
	}
	if (r.code == 0) != arrives || tip() != want {
		m.t.Errorf("%s: exit %d, the push should arrive: %v\n%s%s", name, r.code, arrives, r.out, r.err)
	}
	if left := files(m.t, m.tmp); len(left) > 0 {
		m.t.Errorf("%s: temporary files are left: %v", name, left)
	}
	return r
}

// says fails when the output has not every one of texts, or repeats a value.
func (r result) says(t *testing.T, name string, texts ...string) {
	t.Helper()
	r.want(t, name, r.code, texts...)
}

func TestInstalledHookBlocksAndAllowsPush(t *testing.T) {
	// covers: A1
	t.Parallel()
	m := newMachine(t)
	m.enable()
	repo := m.repo("work")
	m.push(repo, "a clean commit", true)
	m.commit(repo, "b.txt", "contact "+email+"\n")
	m.push(repo, "an email address", false).says(t, "an email address", "b.txt@", "email [P2]")
	m.git(repo, "reset", "-q", "--hard", "HEAD~1")
	m.commit(repo, "c.txt", "two\n")
	m.push(repo, "a clean commit again", true)
}
