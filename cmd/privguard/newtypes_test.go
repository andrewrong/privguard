package main

import (
	"strings"
	"testing"
)

// sourceTypes are the extensions of source code and plain text configuration a
// repository may add without naming them in its types.
const sourceTypes = "py pyi rs swift java kt kts c h cc cpp hpp m mm cs php pl lua scala dart jsx mjs cjs vue svelte " +
	"scss less graphql proto tf gradle cmake mk bash zsh fish ps1 bat vim el lock plist ini cfg conf rst adoc"

// published is a repository whose main branch is already on a remote, so that
// the file types of a later commit are not taken as the repository's own.
func published(t *testing.T) string {
	t.Helper()
	repo, remote := newRepo(t), t.TempDir()
	git(t, remote, "init", "-q", "--bare")
	git(t, repo, "remote", "add", "origin", remote)
	git(t, repo, "push", "-q", "origin", "main")
	return repo
}

// covers: A1
func TestPushAllowsCommonSourceTypes(t *testing.T) {
	t.Parallel()
	repo := published(t)
	for _, ext := range strings.Fields(sourceTypes) {
		write(t, repo, "src/sample."+ext, "x = 1\n")
	}
	commit(t, repo, "src/UPPER.PY", "x = 1\n")
	checkPush(t, repo, newHome(t, "version = 1\n", word+"\n")).want(t, "source types", 0)
}

// covers: A4
func TestNewTypesAreStillScanned(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ file, body, finding string }{
		"rule":        {"a.py", "to = '" + email + "'\n", "email [P2]"},
		"secret":      {"a.tf", "url = \"" + strings.Join([]string{"https:", "//bob:zq-made-up-7", "@", "zqmail.zz/a"}, "") + "\"\n", "url-credentials [P1]"},
		"word":        {"a.lock", "name " + word + "\n", "owner-literal [P2]"},
		"fingerprint": {"a.ini", "paid = " + totalAgain + "\n", "real-data [P2]"},
	} {
		repo := published(t)
		commit(t, repo, c.file, c.body)
		got := checkPush(t, repo, vaultHome(t, "version = 1\n"))
		got.want(t, name, 1, c.file+"@", ":1: "+c.finding)
		got.tellsNothing(t, name)
		if strings.Contains(got.out, "file-type-not-allowed") {
			t.Errorf("%s: the type is refused too:\n%s", name, got.out)
		}
	}
}

// covers: A3
func TestPushExtensionlessFile(t *testing.T) {
	t.Parallel()
	home := newHome(t, "version = 1\n", word+"\n")
	repo := published(t)
	write(t, repo, "Procfile", "web: run\n")
	commit(t, repo, "bin/run", "#!/bin/sh\nexit 0\n")
	checkPush(t, repo, home).want(t, "text", 0)

	for name, body := range map[string]string{"bin/data": "text\x00more", "bin/tool": "\x7fELF\x02\x01\x01"} {
		repo := published(t)
		commit(t, repo, name, body)
		got := checkPush(t, repo, home)
		got.want(t, name, 1, name+"@", "binary [P3]")
		if strings.Contains(got.out, "file-type-not-allowed") {
			t.Errorf("%s: the type is refused too:\n%s", name, got.out)
		}
	}

	// A name that starts with a dot is its own type, as before.
	repo = published(t)
	commit(t, repo, ".envrc", "x\n")
	checkPush(t, repo, home).want(t, "dot file", 1, ".envrc@", "file-type-not-allowed [P3]")
}

// Types that often hold exported data stay out of the default list.
func TestPushRefusesDataFileTypes(t *testing.T) {
	t.Parallel()
	home := newHome(t, "version = 1\n", word+"\n")
	for _, ext := range []string{"xml", "csv", "tsv", "ipynb", "pdf", "log", "ndjson"} {
		repo := published(t)
		commit(t, repo, "data."+ext, "x\n")
		checkPush(t, repo, home).want(t, ext, 1, "data."+ext+"@", "file-type-not-allowed [P3]")
	}
}

// covers: A2
func TestPushRefusesDataFileTypesAndSaysHowToAllow(t *testing.T) {
	t.Parallel()
	repo := published(t)
	commit(t, repo, "data.csv", "x\n")
	checkPush(t, repo, newHome(t, "version = 1\n", word+"\n")).
		want(t, "unregistered", 1, "data.csv@", "file-type-not-allowed [P3]", "registered repository can allow it in `types`")
	checkPush(t, repo, newHome(t, registered(repo, "private", "types = [\".csv\"]\n"), word+"\n")).want(t, "registered", 0)
}
