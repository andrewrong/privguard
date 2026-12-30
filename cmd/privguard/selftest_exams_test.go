package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/andrewrong/privguard/internal/exam"
)

// smallExams are the built-in exam files with cases as the only cases: what a
// test of the command takes in place of the whole exam.
func smallExams(cases string) (fstest.MapFS, error) {
	files := fstest.MapFS{"cases/one.yaml": {Data: []byte(cases)}}
	err := fs.WalkDir(exam.Files(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(name, "cases/") {
			return err
		}
		data, err := fs.ReadFile(exam.Files(), name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	})
	return files, err
}

// repoCases is a small exam that goes through every entry point: a push with a
// base and a tag, a scan and a text.
const repoCases = `- id: push
  op: push
  words: [["zq", "alias"]]
  base:
    - files: [{path: a.txt, lines: [one]}]
  commits:
    - files: [{path: a.txt, lines: [["zq", "alias"]]}]
  tags:
    - {name: v1}
  want:
    - {rule: P2, kind: owner-literal, file: a.txt, line: 1}
- id: scan
  op: scan
  vault: [["7310", "4829", "15"]]
  commits:
    - files: [{path: a.txt, lines: [["7310", "4829", "15"]]}]
  want:
    - {rule: P2, kind: real-data, file: a.txt, line: 1, count: 2}
- id: text
  op: text
  lines: [one]
`

// selftestOf runs selftest on the exam files.
func selftestOf(dir string, files fs.FS, env map[string]string, args ...string) result {
	var out, errs bytes.Buffer
	code := run(app{dir: dir, stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
		getenv: func(k string) string { return env[k] }, exams: files}, append([]string{"selftest"}, args...))
	return result{code, out.String(), errs.String()}
}

// hostile gives the process a user whose git settings and hooks would break any
// repository they applied to. ran is a file a hook of theirs would make.
func hostile(t *testing.T) (user, ran string) {
	t.Helper()
	user = t.TempDir()
	ran = filepath.Join(user, "ran")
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
	return user, ran
}

// leftNothing: none of the directories holds anything and no hook ran.
func leftNothing(t *testing.T, ran string, dirs ...string) {
	t.Helper()
	if _, err := os.Stat(ran); err == nil {
		t.Error("a hook of the user ran")
	}
	for _, at := range dirs {
		left, err := os.ReadDir(at)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range left {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

var whole struct {
	once   sync.Once
	result result
}

// wholeSelftest is "selftest --unsampled" on the built-in exam, taken once for
// all tests of the command, since a run is slow. It runs as a hostile user, and
// must leave nothing behind.
func wholeSelftest(t *testing.T) result {
	t.Helper()
	whole.once.Do(func() {
		user, ran := hostile(t)
		temp, dir := t.TempDir(), t.TempDir()
		t.Setenv("TMPDIR", temp)
		env := map[string]string{"GIT_DIR": filepath.Join(user, "nowhere")}
		whole.result = invoke(t, dir, "", env, "selftest", "--unsampled")
		leftNothing(t, ran, temp, dir)
	})
	return whole.result
}
