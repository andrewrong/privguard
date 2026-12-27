package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
)

// TestPrePushHook pushes to a local bare repository through a pre-push hook
// that runs the built command, as a user would install it.
func TestPrePushHook(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "privguard")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	repo, remote := newRepo(t), t.TempDir()
	git(t, remote, "init", "-q", "--bare")
	git(t, repo, "remote", "add", "origin", remote)
	home := newHome(t, "version = 1\n", word+"\n")
	write(t, repo, ".git/hooks/pre-push", "#!/bin/sh\nPRIVGUARD_HOME='"+home+"' exec '"+bin+"' check-push \"$@\"\n")
	if out, err := exec.Command("chmod", "+x", filepath.Join(repo, ".git/hooks/pre-push")).CombinedOutput(); err != nil {
		t.Fatalf("chmod: %v\n%s", err, out)
	}
	phone := "139" + "00000000"

	push := func(name, secret, kind string) {
		t.Helper()
		cmd := exec.Command("git", "push", "origin", "main")
		cmd.Dir, cmd.Env = repo, privguard.ScrubbedGitEnv()
		out, err := cmd.CombinedOutput()
		sent := git(t, remote, "for-each-ref", "--format=%(objectname)", "refs/heads/main")
		arrived := sent == git(t, repo, "rev-parse", "main")
		if kind == "" {
			if err != nil || !arrived {
				t.Errorf("%s: push refused: %v\n%s", name, err, out)
			}
			return
		}
		if err == nil || arrived || !strings.Contains(string(out), kind+" [P") {
			t.Errorf("%s: push not refused for %s: %v\n%s", name, kind, err, out)
		}
		if strings.Contains(string(out), secret) {
			t.Errorf("%s: the output repeats the value:\n%s", name, out)
		}
	}

	push("clean commit", "", "")
	base := git(t, repo, "rev-parse", "main")
	undo := func() { git(t, repo, "reset", "-q", "--hard", base) }

	commit(t, repo, "b.txt", "contact "+email+"\n")
	push("email", email, "email")
	undo()
	commit(t, repo, "c.txt", "call "+phone+"\n")
	push("phone", phone, "phone")
	undo()

	git(t, repo, "checkout", "-q", "-b", "side")
	commit(t, repo, "m.txt", "side\n")
	git(t, repo, "checkout", "-q", "main")
	commit(t, repo, "m.txt", "main\n")
	cmd := exec.Command("git", "merge", "side")
	cmd.Dir, cmd.Env = repo, gitEnv()
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "CONFLICT") {
		t.Fatalf("expected a merge conflict (%v):\n%s", err, out)
	}
	commit(t, repo, "m.txt", "resolved "+email+"\n")
	if len(strings.Fields(git(t, repo, "rev-list", "--parents", "-n", "1", "HEAD"))) != 3 {
		t.Fatal("HEAD is not a merge commit")
	}
	push("email only in the merge resolution", email, "email")
	undo()

	commit(t, repo, "a.txt", "one\ntwo\n")
	push("second clean commit", "", "")
}
