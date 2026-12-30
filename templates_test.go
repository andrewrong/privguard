package privguard

import (
	"strings"
	"testing"
)

// The helpers that make a repository; each returns the work tree and, when it
// has one, the remote.
func templateHelpers(t *testing.T) map[string]func() (dir, remote string) {
	t.Helper()
	files := map[string]string{"a.txt": "one\n", "sub/b.txt": "two\n"}
	return map[string]func() (string, string){
		"newGateRepo": func() (string, string) { return newGateRepo(t, files).dir, "" },
		"pushRepo": func() (string, string) {
			dir := pushRepo(t, files).dir
			out, err := repos.Command(dir, ScrubbedGitEnv(), "remote", "get-url", "origin").Output()
			if err != nil {
				t.Fatal(err)
			}
			return dir, strings.TrimSpace(string(out))
		},
	}
}

// Not parallel: no other test may start git while the starts are counted.
// The bound is none at all; whoever raises it says why here.
func TestTemplateRepositoryNeedsNoGit(t *testing.T) {
	// covers: A1
	files := map[string]string{"a.txt": "one\n"}
	for helper, take := range map[string]func(){
		"newGateRepo": func() { newGateRepo(t, files) },
		"pushRepo":    func() { pushRepo(t, files) },
	} {
		take()
		before := repos.Starts()
		take()
		if n := repos.Starts() - before; n != 0 {
			t.Errorf("%s: a repository from the template starts git %d times, want 0", helper, n)
		}
	}
}

func TestTemplateRepositoryMatchesFreshOne(t *testing.T) {
	// covers: A1
	t.Parallel()
	files := map[string]string{"a.txt": "one\n", "sub/b.txt": "two\n"}
	describe := func(dir, remote string) string {
		t.Helper()
		if remote == "" {
			return repos.Describe(t, dir, ScrubbedGitEnv(), dir, "DIR")
		}
		roots := []string{remote, "REMOTE", dir, "DIR"}
		return repos.Describe(t, dir, ScrubbedGitEnv(), roots...) + repos.Describe(t, remote, ScrubbedGitEnv(), roots...)
	}
	same := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n%s\nwant, as built from scratch:\n%s", what, got, want)
		}
	}

	fresh := &gateRepo{t: t, dir: t.TempDir()}
	gitIn(t, fresh.dir, nil, "init", "-q", "-b", "main")
	fresh.commit("base", noreplyAddr, files)
	gitIn(t, fresh.dir, nil, "tag", "base")
	helpers := templateHelpers(t)
	dir, _ := helpers["newGateRepo"]()
	same("newGateRepo", describe(dir, ""), describe(fresh.dir, ""))

	bare := t.TempDir()
	gitIn(t, bare, nil, "init", "-q", "--bare", "-b", "main")
	fresh.git("remote", "add", "origin", bare)
	fresh.git("push", "-q", "origin", "main")
	dir, remote := helpers["pushRepo"]()
	same("pushRepo", describe(dir, remote), describe(fresh.dir, bare))
}

func TestTemplateRepositoriesAreIndependent(t *testing.T) {
	// covers: A2
	t.Parallel()
	for helper, take := range templateHelpers(t) {
		changed, changedRemote := take()
		other, otherRemote := take()
		describe := func() string {
			t.Helper()
			d := repos.Describe(t, other, ScrubbedGitEnv())
			if otherRemote != "" {
				d += repos.Describe(t, otherRemote, ScrubbedGitEnv())
			}
			return d
		}
		before := describe()
		r := &gateRepo{t: t, dir: changed}
		r.commit("work", noreplyAddr, map[string]string{"b.txt": "two\n", "a.txt": "changed\n"})
		r.git("config", "core.abbrev", "12")
		r.git("tag", "moved")
		if changedRemote != "" {
			r.git("push", "-q", "origin", "main")
		}
		if after := describe(); after != before {
			t.Errorf("%s: changing one repository changed another:\n%s\nwas:\n%s", helper, after, before)
		}
	}
}
