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

// smallCases is an exam of few cases: one for each way in, with a repository, a
// tag, a remote and a fingerprint store.
const smallCases = `- id: small-text
  op: text
  vault: [["7310", "4829", "15"]]
  lines: [["account 7310", "482915"]]
  want:
    - {rule: P2, kind: real-data, file: stdin, line: 1}
- id: small-push
  op: push
  base:
    - files: [{path: a.txt, lines: ["one"]}]
  commits:
    - files: [{path: b.txt, lines: [["qa", "@", "zqmail.zz"]]}]
  tags:
    - {name: v1}
  want:
    - {rule: P2, kind: email, file: b.txt, line: 1}
- id: small-scan
  op: scan
  commits:
    - files: [{path: a.txt, lines: [["qa", "@", "zqmail.zz"]]}]
  want:
    - {rule: P2, kind: email, file: a.txt, line: 1, count: 2}
`

// examOf are the built-in exam files with cases as the only cases. The whole
// exam is taken once in the tests of this package (see wholeSelftest), every
// other test takes a small one.
func examOf(t *testing.T, cases string) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{"cases/small.yaml": {Data: []byte(cases)}}
	err := fs.WalkDir(exam.Files(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(name, "cases/") {
			return err
		}
		data, err := fs.ReadFile(exam.Files(), name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// selftestOf runs "privguard selftest" on the exam files.
func selftestOf(dir string, files fs.FS, env map[string]string, args ...string) result {
	var out, errs bytes.Buffer
	code := run(app{dir: dir, stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
		getenv: func(k string) string { return env[k] }, exams: files}, append([]string{"selftest"}, args...))
	return result{code, out.String(), errs.String()}
}

// hostileUser is a user whose git settings and hooks would change or break
// every repository made with them, and the places a run could leave something.
type hostileUser struct {
	ran, temp, dir string
	env            map[string]string
}

func hostile(t *testing.T) hostileUser {
	t.Helper()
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
	return hostileUser{ran: ran, temp: temp, dir: dir, env: map[string]string{"GIT_DIR": filepath.Join(user, "nowhere")}}
}

// untouched fails when a hook of the user ran or a run left something behind.
func (u hostileUser) untouched(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(u.ran); err == nil {
		t.Error("a hook of the user ran")
	}
	for _, at := range []string{u.temp, u.dir} {
		left, err := os.ReadDir(at)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range left {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

var builtIn struct {
	sync.Once
	result
}

// wholeSelftest is "privguard selftest --unsampled" on the built-in exam, taken
// once, for a hostile user.
func wholeSelftest(t *testing.T) result {
	t.Helper()
	builtIn.Do(func() {
		// A subtest, so the user's settings end with the run.
		t.Run("the whole exam", func(t *testing.T) {
			u := hostile(t)
			builtIn.result = invoke(t, u.dir, "", u.env, "selftest", "--unsampled")
			u.untouched(t)
		})
	})
	return builtIn.result
}
