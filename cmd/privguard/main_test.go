package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/testrepo"
)

const noreply = "bot@users.noreply.example"

var (
	word  = "zq" + "alias"
	email = strings.Join([]string{"qa", "@", "zqmail", ".", "zz"}, "")
)

// repos is the git of the tests of this package.
var repos testrepo.Set

// gitEnv carries a test identity: a CI runner has none configured.
func gitEnv() []string {
	return append(repos.Env(privguard.ScrubbedGitEnv()), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL="+noreply,
		"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL="+noreply)
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := repos.Command(dir, gitEnv(), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T, dir, name, body string) {
	t.Helper()
	write(t, dir, name, body)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "work")
}

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	repos.Copy(t, "one commit", func(dirs map[string]string) {
		git(t, dirs["work"], "init", "-q", "-b", "main")
		commit(t, dirs["work"], "a.txt", "one\n")
	}, testrepo.Part{Name: "work", To: dir})
	return dir
}

// newHome is a config directory: config.toml holding body and a global list.
func newHome(t *testing.T, body, words string) string {
	t.Helper()
	home := t.TempDir()
	write(t, home, "config.toml", body)
	if words != "" {
		write(t, home, "words/global.txt", words)
	}
	return home
}

func registered(repo, visibility, more string) string {
	return "version = 1\n[[repo]]\nname = \"demo\"\npath = " + `'` + repo + `'` + "\nvisibility = \"" + visibility + "\"\n" + more
}

type result struct {
	code     int
	out, err string
}

func invoke(t *testing.T, dir, stdin string, env map[string]string, args ...string) result {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(app{dir: dir, stdin: strings.NewReader(stdin), stdout: &out, stderr: &errs,
		getenv: func(k string) string { return env[k] }, now: func() time.Time { return refreshedAt },
		withTimeout: noDeadline}, args)
	return result{code, out.String(), errs.String()}
}

func pushLine(t *testing.T, repo string) string {
	return "refs/heads/main " + git(t, repo, "rev-parse", "main") + " refs/heads/main " + strings.Repeat("0", 40) + "\n"
}

func checkPush(t *testing.T, repo, home string) result {
	t.Helper()
	return invoke(t, repo, pushLine(t, repo), nil, "check-push", "--home", home, "origin", "url")
}

func (r result) want(t *testing.T, name string, code int, texts ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("%s: exit %d, want %d\n%s%s", name, r.code, code, r.out, r.err)
	}
	for _, s := range texts {
		if !strings.Contains(r.out+r.err, s) {
			t.Errorf("%s: missing %q\n%s%s", name, s, r.out, r.err)
		}
	}
	if strings.Contains(r.out+r.err, email) || strings.Contains(r.out+r.err, word) {
		t.Errorf("%s: the output repeats a value:\n%s%s", name, r.out, r.err)
	}
}

func TestCheckPushFailsClosedOnConfig(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	invoke(t, repo, pushLine(t, repo), nil, "check-push").want(t, "no home", 2, "PRIVGUARD_HOME")
	checkPush(t, repo, filepath.Join(t.TempDir(), "none")).want(t, "missing directory", 2)
	checkPush(t, repo, t.TempDir()).want(t, "no config.toml", 2)
	for name, body := range map[string]string{
		"empty":            "",
		"comment only":     "# nothing\n",
		"unknown key":      "version = 1\nvisiblity = \"private\"\n",
		"bad version":      "version = 2\n",
		"no visibility":    "version = 1\n[[repo]]\nname = \"demo\"\npath = '" + repo + "'\n",
		"bad visibility":   registered(repo, "internal", ""),
		"name with a path": strings.Replace(registered(repo, "private", ""), `"demo"`, `"../demo"`, 1),
		"twice":            registered(repo, "private", "") + strings.TrimPrefix(registered(repo, "public", ""), "version = 1\n"),
		"not toml":         "version = \n",
	} {
		checkPush(t, repo, newHome(t, body, word+"\n")).want(t, name, 2)
	}
}

func TestCheckPushStrictnessByVisibility(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	bare := "version = 1\n"
	checkPush(t, repo, newHome(t, bare, "")).want(t, "unregistered, no words", 2, "words")
	checkPush(t, repo, newHome(t, bare, "# none\n")).want(t, "unregistered, empty words", 2)
	checkPush(t, repo, newHome(t, registered(repo, "public", ""), "")).want(t, "public, no words", 2)
	checkPush(t, repo, newHome(t, registered(repo, "private", ""), "")).want(t, "private, no words", 0, "warning")
	checkPush(t, repo, newHome(t, bare, word+"\n")).want(t, "clean", 0)

	commit(t, repo, ".privguard/allow.yaml", "reasons:\n  - id: sample\n    why: test\n")
	remote := t.TempDir()
	git(t, remote, "init", "-q", "--bare")
	git(t, repo, "remote", "add", "origin", remote)
	git(t, repo, "push", "-q", "origin", "main")
	commit(t, repo, "b.txt", email+" gitleaks"+":allow privguard"+":allow sample\n")
	checkPush(t, repo, newHome(t, registered(repo, "private", ""), word+"\n")).want(t, "private honours the marker", 0)
	checkPush(t, repo, newHome(t, registered(repo, "public", ""), word+"\n")).want(t, "public ignores it", 1, "b.txt@", "email [P2]")
	checkPush(t, repo, newHome(t, bare, word+"\n")).want(t, "unregistered is public", 1, "fix:")
}

func TestCheckPushUsesProjectWordsInWorktreesToo(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := newHome(t, registered(repo, "private", ""), "# none\n")
	write(t, home, "words/demo.txt", word+"\n")
	tree := filepath.Join(t.TempDir(), "tree")
	git(t, repo, "worktree", "add", "-q", "-b", "side", tree)
	commit(t, tree, "c.txt", word+"\n")
	line := "refs/heads/side " + git(t, tree, "rev-parse", "HEAD") + " refs/heads/side " + strings.Repeat("0", 40) + "\n"
	invoke(t, tree, line, map[string]string{"PRIVGUARD_HOME": home}, "check-push").want(t, "worktree", 1, "owner-literal", "commit")
}

func TestCheckPushToolErrorsExit2(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := newHome(t, "version = 1\n", word+"\n")
	invoke(t, repo, "garbage\n", nil, "check-push", "--home", home).want(t, "bad input", 2)
	invoke(t, t.TempDir(), pushLine(t, repo), nil, "check-push", "--home", home).want(t, "not a repository", 2)
}

func TestCheckText(t *testing.T) {
	t.Parallel()
	home := newHome(t, "version = 1\n", word+"\n")
	dir := t.TempDir()
	invoke(t, dir, "hello\n", nil, "check-text", "--home", home).want(t, "clean", 0)
	invoke(t, dir, "one\nto "+email+" gitleaks"+":allow\n"+word+"\n", nil, "check-text", "--home", home).
		want(t, "hit", 1, "stdin:2: email [P2]", "stdin:3: owner-literal [P2]", "fix:")
	invoke(t, dir, "hello\n", nil, "check-text", "--home", newHome(t, "version = 1\n", "")).want(t, "no words", 2)
}

func TestScan(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	home := newHome(t, "version = 1\n", word+"\n")
	invoke(t, t.TempDir(), "", nil, "scan", "--home", home, repo).want(t, "clean", 0)
	commit(t, repo, "b.txt", word+"\n")
	commit(t, repo, "b.txt", "gone\n")
	invoke(t, t.TempDir(), "", nil, "scan", "--home", home, repo).want(t, "history", 1, "b.txt@", "owner-literal")
	invoke(t, repo, "", nil, "scan", "--home", newHome(t, registered(repo, "private", ""), ""), repo).want(t, "no words", 2)
	invoke(t, repo, "", nil, "scan", "--home", home, t.TempDir()).want(t, "not a repository", 2)
}

func TestUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"nope"}, {"scan"}, {"check-text", "extra"}} {
		invoke(t, t.TempDir(), "", nil, args...).want(t, strings.Join(args, " "), 2, "usage")
	}
}
