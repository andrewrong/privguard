package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// covers: A1
func TestRequiredTermsPathInsideAnotherRepo(t *testing.T) {
	t.Parallel()
	// The registered path was a repository; now it is a plain directory of
	// another one.
	outer := repoAt(t, "outer")
	inside := filepath.Join(outer, "notes")
	commit(t, outer, "notes/a.txt", "one\n")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	moved := repoAt(t, "demo")
	for name, path := range map[string]string{"directory": inside, "link to it": link, "git directory": filepath.Join(outer, ".git", "refs")} {
		env := map[string]string{homeEnv: deadEntry(t, path, "")}
		invoke(t, moved, "hello\n", env, "check-text").want(t, name+": moved", 2, `"demo"`, "repo.path")
		// The entry is not that of the outer repository: its words list is not
		// loaded there.
		invoke(t, outer, "hello\n", env, "check-text").want(t, name+": outer", 0, deadWarning)
		invoke(t, outer, "", env, "scan", outer).want(t, name+": outer scan", 0,
			"no project words list (the repository is not registered)")
	}
}

// covers: A1
func TestRequiredTermsPathInsideAnotherRepoDoctor(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	inside := filepath.Join(dir, "notes")
	write(t, c.home, "words/global.txt", word+"\n")
	write(t, c.home, "words/demo.txt", word+"\n")
	write(t, dir, "notes/a.txt", "one\n")
	c.config(entry("demo", inside, "private") + requireTerms)
	r := c.doctor()
	r.want(t, "inside another repository", 1, "1 problem")
	r.wantLine(t, "config directory", "problem:", `"demo"`, "repo.path", "inside a git repository", "require_terms")
	// The outer repository is not registered by it.
	r.wantLine(t, "root 1: work", "hint:", "not registered")

	// Without require_terms the entry is that of the whole repository, as before.
	c.config(entry("demo", inside, "private"))
	c.doctor().want(t, "optional", 0, "0 problems, 0 unknown, 0 hints")
}

// A path that is the repository itself keeps matching.
func TestRequiredTermsPathForms(t *testing.T) {
	t.Parallel()
	project := "zq" + "project"
	main := repoAt(t, "main")
	base := t.TempDir()
	tree, bare := filepath.Join(base, "tree"), filepath.Join(base, "bare.git")
	git(t, main, "worktree", "add", "-q", "-b", "side", tree)
	git(t, base, "clone", "-q", "--bare", main, bare)
	link := func(name, to string) string {
		t.Helper()
		p := filepath.Join(base, name)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, c := range map[string]struct{ path, dir string }{
		"main directory":   {main, main},
		"trailing slash":   {main + "/", main},
		"work tree":        {tree, main},
		"bare repository":  {bare, bare},
		"link to main":     {link("to-main", main), main},
		"link to the tree": {link("to-tree", tree), tree},
		"link to bare":     {link("to-bare", bare), bare},
	} {
		home := deadEntry(t, c.path, "")
		write(t, home, "words/demo.txt", project+"\n")
		got := invoke(t, c.dir, "a "+project+"\n", map[string]string{homeEnv: home}, "check-text")
		got.want(t, name, 1, "stdin:1: owner-literal")
		if got.err != "" {
			t.Errorf("%s: stderr %q", name, got.err)
		}
	}
}

// covers: A3
func TestRequiredTermsRefusesGlobalName(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	config := func(name, more string) string {
		return strings.Replace(registered(repo, "private", more), `"demo"`, `"`+name+`"`, 1)
	}
	for _, name := range []string{"global", "Global"} {
		home := newHome(t, config(name, requireTerms), word+"\n")
		for command, got := range requiredCommands(t, repo, home) {
			got.want(t, name+" "+command, 2, "config.toml: repo 1", "require_terms", "words/global.txt")
		}
	}
	// Without require_terms the name is as good as another.
	checkPush(t, repo, newHome(t, config("global", ""), word+"\n")).want(t, "optional", 0)
}

// covers: A4
func TestRequiredTermsRemoteForms(t *testing.T) {
	t.Parallel()
	home := deadEntry(t, filepath.Join(t.TempDir(), "gone"), "")
	const base = "https://example.com/team/"
	for name, c := range map[string]struct {
		url, push string // the addresses of the remote, as they are written
		config    string // the git configuration of the user
	}{
		"ends in /.git":  {url: base + "demo/.git"},
		"local /.git/":   {url: "/srv/demo/.git/"},
		"ends in .GIT":   {url: base + "demo.GIT"},
		"ends in /.GIT":  {url: base + "Demo/.GIT"},
		"insteadOf":      {url: "short:it", config: "[url \"" + base + "demo.git\"]\n\tinsteadOf = short:it\n"},
		"push insteadOf": {url: base + "other", config: "[url \"" + base + "demo\"]\n\tpushInsteadOf = " + base + "other\n"},
		"of a push URL":  {url: base + "other", push: "short:it", config: "[url \"" + base + "demo\"]\n\tinsteadOf = short:it\n"},
		// The address as written still counts.
		"rewritten away": {url: base + "demo", config: "[url \"" + base + "other\"]\n\tinsteadOf = " + base + "demo\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := repoAt(t, "work")
			git(t, dir, "remote", "add", "origin", c.url)
			if c.push != "" {
				git(t, dir, "remote", "set-url", "--push", "origin", c.push)
			}
			user := filepath.Join(t.TempDir(), "gitconfig")
			write(t, filepath.Dir(user), filepath.Base(user), c.config)
			env := map[string]string{homeEnv: home, "GIT_CONFIG_GLOBAL": user, "GIT_CONFIG_NOSYSTEM": "1"}
			invoke(t, dir, "hello\n", env, "check-text").want(t, name, 2, `"demo"`, "repo.path")
		})
	}
}

// covers: A5
func TestCompareRequireTermsTurnedOff(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := func(config string) string {
		h := newHome(t, config, word+"\n")
		write(t, h, "words/demo.txt", word+"\n")
		return h
	}
	required := home(registered(repo, "public", requireTerms))
	const said = "loosened: [[repo]] require_terms is turned off"
	for name, config := range map[string]string{
		"false": registered(repo, "public", "require_terms = false\n"),
		"gone":  registered(repo, "public", ""),
	} {
		compareHomes(t, required, home(config), repo).want(t, name, 1, "repo 1 ("+filepath.Base(repo)+"): "+said)
	}
	compareHomes(t, required, required, repo).want(t, "kept", 0)
	compareHomes(t, home(registered(repo, "public", "")), required, repo).want(t, "turned on", 0)
}
