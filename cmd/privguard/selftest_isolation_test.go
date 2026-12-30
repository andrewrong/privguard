package main

import (
	"os"
	"path/filepath"
	"testing"
)

// covers: A8
func TestSelftestIsIsolated(t *testing.T) {
	plain := invoke(t, t.TempDir(), "", nil, "selftest")
	plain.want(t, "without settings", 0)

	user, temp, dir := t.TempDir(), t.TempDir(), t.TempDir()
	ran := filepath.Join(user, "ran")
	for _, hook := range []string{"pre-commit", "commit-msg", "post-commit", "reference-transaction"} {
		for _, at := range []string{"hooks", "template/hooks"} {
			write(t, user, at+"/"+hook, "#!/bin/sh\ntouch '"+ran+"'\nexit 1\n")
			if err := os.Chmod(filepath.Join(user, at, hook), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(t, user, "ignore", "*\n")
	write(t, user, ".gitconfig", "[core]\n\thooksPath = "+filepath.Join(user, "hooks")+
		"\n\texcludesFile = "+filepath.Join(user, "ignore")+"\n\tautocrlf = true\n"+
		"[init]\n\ttemplateDir = "+filepath.Join(user, "template")+"\n\tdefaultObjectFormat = sha256\n"+
		"[commit]\n\tgpgSign = true\n[gpg]\n\tprogram = false\n")
	t.Setenv("HOME", user)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(user, ".gitconfig"))
	t.Setenv("GIT_TEMPLATE_DIR", filepath.Join(user, "template"))
	t.Setenv("GIT_DIR", filepath.Join(user, "nowhere"))
	t.Setenv("TMPDIR", temp)

	r := invoke(t, dir, "", map[string]string{"GIT_DIR": filepath.Join(user, "nowhere")}, "selftest")
	if r != plain {
		t.Errorf("with the user's settings: %+v, without: %+v", r, plain)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("a hook of the user ran")
	}
	for _, at := range []string{temp, dir} {
		left, err := os.ReadDir(at)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range left {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}
