package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const requireTerms = "require_terms = true\n"

// requiredCommands runs every command that refuses a repository whose required
// words list it cannot use.
func requiredCommands(t *testing.T, repo, home string) map[string]result {
	t.Helper()
	env := map[string]string{homeEnv: home}
	return map[string]result{
		"scan":           invoke(t, repo, "", env, "scan", repo),
		"check-push":     invoke(t, repo, pushLine(t, repo), env, "check-push", "origin", "url"),
		"check-text":     invoke(t, repo, "hello\n", env, "check-text"),
		"review":         invoke(t, repo, "", env, "review"),
		"review dismiss": invoke(t, repo, "", env, "review", "dismiss", "01234567"),
		"fake --text":    invoke(t, repo, "hello\n", env, "fake", "--text", "--seed", "1", "-"),
	}
}

// covers: A1
func TestRequiredTermsMissingOrEmpty(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	for _, visibility := range []string{"public", "private"} {
		for name, c := range map[string]struct {
			prepare func(t *testing.T, list string)
			reason  string
		}{
			"missing": {func(*testing.T, string) {}, "is missing"},
			"empty": {func(t *testing.T, list string) {
				write(t, filepath.Dir(list), filepath.Base(list), "\n# none\n\n")
			}, "has no word"},
			"unreadable": {func(t *testing.T, list string) {
				if err := os.MkdirAll(list, 0o700); err != nil {
					t.Fatal(err)
				}
			}, "cannot be read"},
		} {
			t.Run(visibility+" "+name, func(t *testing.T) {
				// The model command would leave a file behind if it were started.
				started := filepath.Join(t.TempDir(), "started")
				more := requireTerms + "review = true\n[review]\ncommand = [\"touch\", '" + started + "']\n"
				home := newHome(t, registered(repo, visibility, more), word+"\n")
				c.prepare(t, filepath.Join(home, "words", "demo.txt"))
				for command, got := range requiredCommands(t, repo, home) {
					got.want(t, command, 2, `"demo"`, "require_terms", c.reason)
					if got.out != "" {
						t.Errorf("%s: stdout %q, want nothing", command, got.out)
					}
				}
				if _, err := os.Stat(started); err == nil {
					t.Error("review started the model command")
				}
			})
		}
	}
	home := newHome(t, registered(repo, "private", requireTerms), "")
	write(t, home, "words/demo.txt", word+"\n")
	checkPush(t, repo, home).want(t, "filled", 0)
}

// deadEntry is a config directory whose [[repo]] "demo" requires terms and has
// a path that leads nowhere.
func deadEntry(t *testing.T, path, more string) string {
	t.Helper()
	home := newHome(t, registered(path, "private", requireTerms+more), word+"\n")
	write(t, home, "words/demo.txt", word+"\n")
	return home
}

// repoAt makes a repository with one commit in a directory of this name.
func repoAt(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	git(t, filepath.Dir(dir), "init", "-q", "-b", "main", dir)
	commit(t, dir, "a.txt", "one\n")
	return dir
}

// covers: A2
func TestRequiredTermsDeadPath(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "gone")
	for name, c := range map[string]struct {
		path  string
		setup func(t *testing.T) string // the directory the commands run in
	}{
		"directory name, other case": {missing, func(t *testing.T) string { return repoAt(t, "Demo") }},
		"path is no repository":      {t.TempDir(), func(t *testing.T) string { return repoAt(t, "demo") }},
		"work tree": {missing, func(t *testing.T) string {
			tree := filepath.Join(t.TempDir(), "tree")
			git(t, repoAt(t, "demo"), "worktree", "add", "-q", "-b", "side", tree)
			return tree
		}},
		"separate git directory": {missing, func(t *testing.T) string {
			dir := filepath.Join(t.TempDir(), "demo")
			git(t, t.TempDir(), "init", "-q", "-b", "main", "--separate-git-dir", filepath.Join(t.TempDir(), "store"), dir)
			commit(t, dir, "a.txt", "one\n")
			return dir
		}},
		"https remote": {missing, func(t *testing.T) string {
			dir := repoAt(t, "work")
			git(t, dir, "remote", "add", "origin", "https://example.com/team/other.git")
			git(t, dir, "remote", "add", "second", "https://example.com/team/DEMO.git/")
			return dir
		}},
		"scp remote": {missing, func(t *testing.T) string {
			dir := repoAt(t, "work")
			git(t, dir, "remote", "add", "origin", "git"+"@"+"example.com:demo.git")
			return dir
		}},
		"push URL": {missing, func(t *testing.T) string {
			dir := repoAt(t, "work")
			git(t, dir, "remote", "add", "origin", "https://example.com/team/other")
			git(t, dir, "remote", "set-url", "--push", "origin", "https://example.com/team/demo")
			return dir
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := c.setup(t)
			started := filepath.Join(t.TempDir(), "started")
			home := deadEntry(t, c.path, "review = true\n[review]\ncommand = [\"touch\", '"+started+"']\n")
			env := map[string]string{homeEnv: home}
			head := git(t, dir, "rev-parse", "HEAD")
			push := "refs/heads/x " + head + " refs/heads/x " + strings.Repeat("0", 40) + "\n"
			for command, got := range map[string]result{
				"scan":           invoke(t, dir, "", env, "scan", dir),
				"check-push":     invoke(t, dir, push, env, "check-push", "origin", "url"),
				"check-text":     invoke(t, dir, "hello\n", env, "check-text"),
				"review":         invoke(t, dir, "", env, "review"),
				"review dismiss": invoke(t, dir, "", env, "review", "dismiss", "01234567"),
				"fake --text":    invoke(t, dir, "hello\n", env, "fake", "--text", "--seed", "1", "-"),
			} {
				got.want(t, command, 2, `"demo"`, "repo.path")
			}
			if _, err := os.Stat(started); err == nil {
				t.Error("review started the model command")
			}
		})
	}
}

const deadWarning = "leads to no git repository"

func TestDeadPathDoesNotAffectOtherRepos(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "gone")
	// The dead entry is "demo"; "other" is registered and has its name in a
	// remote, "work" is not registered.
	other, work := repoAt(t, "other"), repoAt(t, "work")
	git(t, other, "remote", "add", "origin", "https://example.com/team/demo.git")
	git(t, work, "remote", "add", "origin", "https://example.com/demo/work.git")
	commit(t, work, "b.txt", word+"\n")
	more := "[[repo]]\nname = \"other\"\npath = '" + other + "'\nvisibility = \"private\"\n"
	home := deadEntry(t, missing, more)
	without := newHome(t, "version = 1\n"+more, word+"\n")
	for _, c := range []struct {
		name, dir string
		warned    bool
	}{{"registered", other, false}, {"unregistered", work, true}} {
		for _, args := range [][]string{{"scan", c.dir}, {"check-push", "origin", "url"}, {"check-text"}} {
			run := func(home string) result {
				stdin := "a " + word + "\n"
				if args[0] == "check-push" {
					stdin = pushLine(t, c.dir)
				}
				return invoke(t, c.dir, stdin, map[string]string{homeEnv: home}, args...)
			}
			before, got := run(without), run(home)
			if got.code != before.code || got.out != before.out {
				t.Errorf("%s %s: exit %d and %q, before %d and %q\n%s", c.name, args[0], got.code, got.out, before.code, before.out, got.err)
			}
			if strings.Contains(got.err, deadWarning) != c.warned {
				t.Errorf("%s %s: warned %v, want %v\n%s", c.name, args[0], !c.warned, c.warned, got.err)
			}
		}
	}
	// Outside of a repository the name of the directory says nothing.
	plain := filepath.Join(t.TempDir(), "demo")
	write(t, plain, "a.txt", "x\n")
	env := map[string]string{homeEnv: home}
	for name, got := range map[string]result{
		"check-text":  invoke(t, plain, "hello\n", env, "check-text"),
		"fake --text": invoke(t, plain, "hello\n", env, "fake", "--text", "--seed", "1", "-"),
	} {
		got.want(t, name, 0, deadWarning)
	}
	// Without require_terms a dead path goes unnoticed, as before.
	optional := newHome(t, registered(missing, "private", ""), word+"\n")
	got := invoke(t, repoAt(t, "demo"), "hello\n", map[string]string{homeEnv: optional}, "check-text")
	if got != (result{}) {
		t.Errorf("optional: %+v", got)
	}
}

// Without require_terms a missing list changes nothing.
func TestTermsStayOptionalByDefault(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	for _, more := range []string{"", "require_terms = false\n"} {
		for visibility, words := range map[string]string{"private": "", "public": word + "\n"} {
			home := newHome(t, registered(repo, visibility, more), words)
			env := map[string]string{homeEnv: home}
			checkPush(t, repo, home).want(t, visibility+" push", 0)
			invoke(t, repo, "hello\n", env, "check-text").want(t, visibility+" text", 0)
			scan := 0
			if words == "" {
				scan = 2 // a first publication needs a list
			}
			invoke(t, repo, "", env, "scan", repo).want(t, visibility+" scan", scan)
		}
	}
}

// covers: A5
func TestScanReportsTermCounts(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	two := "# mine\n" + word + "\n\n" + word + "b\n"
	for name, c := range map[string]struct {
		config, project, line string
	}{
		"both lists": {registered(repo, "private", ""), two, "1 global, 2 of the project"},
		"empty list": {registered(repo, "private", ""), "# none\n", "1 global, 0 of the project"},
		"no list":    {registered(repo, "private", ""), "", "1 global; no project words list (words/demo.txt is missing)"},
		"no entry":   {"version = 1\n", two, "1 global; no project words list (the repository is not registered)"},
	} {
		home := newHome(t, c.config, word+"\n")
		if c.project != "" {
			write(t, home, "words/demo.txt", c.project)
		}
		got := invoke(t, repo, "", nil, "scan", "--home", home, repo)
		if want := (result{err: countLine + c.line + "\n"}); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	// The other commands do not write the line.
	home := newHome(t, "version = 1\n", word+"\n")
	for name, got := range map[string]result{
		"push": checkPush(t, repo, home),
		"text": invoke(t, repo, "hello\n", nil, "check-text", "--home", home),
	} {
		if got != (result{}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

const countLine = "privguard scan: words loaded: "

// onlyCounts reports whether errs is the one line of scan about its words lists.
func onlyCounts(errs string) bool {
	return strings.HasPrefix(errs, countLine) && strings.Index(errs, "\n") == len(errs)-1
}
