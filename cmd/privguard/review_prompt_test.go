package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// The name a repository is registered under stays on this machine, and so do
// the paths of it and of the config directory.
func TestReviewPromptHasNoRepositoryName(t *testing.T) {
	t.Parallel()
	const name = "quillfeather-ledger"
	m := newModel(t)
	config := strings.Replace(registered(m.repo, "private", "review = true\n"), `"demo"`, `"`+name+`"`, 1)
	write(t, m.home, "config.toml", config+m.section())
	m.review().want(t, "review", 0)
	readFile(t, filepath.Join(m.home, "review", name+".json")) // the name is in use
	prompt := m.got("prompt", 1)
	if !strings.Contains(prompt, "\n1: one\n") {
		t.Fatalf("the prompt lacks the file:\n%s", prompt)
	}
	for _, private := range []string{name, m.repo, m.home} {
		if strings.Contains(prompt, private) {
			t.Errorf("the prompt holds %q:\n%s", private, prompt)
		}
	}
}

// A state written under earlier instructions holds nothing of them: it is read
// as it is, and the lines read then are not judged again.
func TestReviewStateSurvivesNewInstructions(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	done := m.head()
	commit(t, m.repo, "a.txt", "one\r\ntwo\r\nthree\r\n")
	// The key, the finding and the position of a run that stopped after the
	// commit message and two lines of the file. The ID is the HMAC-SHA256 of
	// "a.txt", a zero byte and "two\r" with this key.
	const id = "ffdba6a2"
	write(t, m.home, "review/key", strings.Repeat("k", 32))
	write(t, m.home, "review/demo.json", `{"version":1,"position":{"done":"`+done+`","target":"`+m.head()+
		`","block":1,"line":2},"findings":[{"id":"`+id+`","file":"a.txt","line":2,"commit":"`+m.head()+
		`","code":"internal"}]}`)
	m.review().want(t, "resumed", 1, "a.txt@"+short(t, m.repo, "HEAD")+":2: internal: may hold an internal name ["+id+"]")
	want := "#2 file a.txt (commit " + short(t, m.repo, "HEAD") + ")\n1| one\n2| two\n3: three\n"
	if got := m.material(1); got != want {
		t.Errorf("material:\n%s\nwant\n%s", got, want)
	}
	if at, target := m.position(); at != m.head() || target != "" || m.calls() != 1 {
		t.Errorf("position %s, %s after %d calls", at, target, m.calls())
	}
	if !strings.Contains(m.state(), `"version": 1`) || !strings.Contains(m.state(), id) {
		t.Errorf("state:\n%s", m.state())
	}
}
