package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withVault gives m a vault that holds total and accountText.
func (m model) withVault() {
	m.t.Helper()
	config := registered(m.repo, "private", "review = true\n") + m.section() +
		vaultBlock(`name = "`+vaultName+`"`, `command = ["none"]`)
	write(m.t, m.home, "config.toml", config)
	fill(m.t, m.home, vaultName, refreshedAt, total, accountText)
}

// covers: A5
func TestReviewPromptHoldsNoFlaggedData(t *testing.T) {
	m := newModel(t)
	m.withVault()
	t.Setenv(homeEnv, m.home) // also in the environment of the test itself
	secret := strings.Join([]string{"gh", "p_", "R7kQ2mX9vL4tP8wZ", "3bN6cD1fG5hJ0sA2", "yU9a"}, "")
	flagged := []string{word, email, totalAgain, accountText, secret}
	write(t, m.repo, email+".txt", "in a named file\n")
	write(t, m.repo, "b.txt", "before\nx "+strings.Join(flagged, "\ny ")+"\nafter\n")
	git(t, m.repo, "add", "-A")
	git(t, m.repo, "commit", "-q", "-m", "work\n\nfor "+word)
	m.review("--full").want(t, "whole tree", 0)
	commit(t, m.repo, "c.txt", "z "+strings.Join(flagged, "\nz ")+"\n")
	m.review().want(t, "new commit", 0)

	var private []string
	for name, content := range vaultFiles(t, m.home) {
		if name == "key" {
			private = append(private, content, hex.EncodeToString([]byte(content)))
			continue
		}
		for line := range strings.Lines(content) {
			if fields := strings.Fields(line); fields[0] == "fp" {
				private = append(private, fields[1:]...)
			}
		}
	}
	key := readFile(t, filepath.Join(m.home, "review", "key"))
	private = append(private, key, hex.EncodeToString([]byte(key)), vaultName, m.home, m.repo)
	if len(private) != 11 || m.calls() != 2 {
		t.Fatalf("%d private values, %d calls", len(private), m.calls())
	}
	for call := 1; call <= m.calls(); call++ {
		prompt := m.got("prompt", call)
		if !strings.Contains(prompt, ": [withheld]\n") {
			t.Errorf("prompt %d has no withheld line:\n%s", call, prompt)
		}
		for _, value := range append(flagged, private...) {
			if strings.Contains(prompt, value) {
				t.Errorf("prompt %d holds %q", call, value)
			}
		}
		if strings.Contains(m.got("env", call), homeEnv) {
			t.Errorf("the environment of call %d tells the config directory", call)
		}
	}
	if !strings.Contains(m.got("prompt", 1), "file [withheld name] (commit ") {
		t.Errorf("the first prompt lacks the withheld name:\n%s", m.got("prompt", 1))
	}

	// What a rule matches only in the finished prompt is not sent either.
	commit(t, m.repo, "d.txt", "new\n")
	done, _ := m.position()
	for name, c := range map[string]struct{ word, says string }{
		"in the heading of a block": {short(t, m.repo, "HEAD"), "commit message"},
		"in the instructions":       {"instructions", "words list"},
	} {
		write(t, m.home, "words/global.txt", c.word+"\n")
		m.review().want(t, name, 2, "nothing was sent", c.says)
		if at, _ := m.position(); at != done || m.calls() != 2 {
			t.Errorf("%s: position %s after %d calls", name, at, m.calls())
		}
	}
}

// A vault that was never refreshed finds nothing: its values would be sent.
func TestReviewNeedsRefreshedVault(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.withVault()
	if err := os.RemoveAll(filepath.Join(m.home, "vault")); err != nil {
		t.Fatal(err)
	}
	m.review().want(t, "never refreshed", 2, "privguard vault refresh")
	if m.calls() != 0 {
		t.Error("the model was started")
	}
}

// covers: A6
func TestReviewOutputNeverQuotes(t *testing.T) {
	t.Parallel()
	m := newModel(t, "max_prompt_bytes = 9000", "max_calls = 2")
	m.withVault()
	const said, noise = "zqreason", "zqnoise"
	const line, body = "ask Quillfeather about it", "for heron"
	quiet := func(name string, got result, code int) {
		t.Helper()
		got.want(t, name, code)
		texts := map[string]string{"the output": got.out + got.err}
		if _, err := os.Stat(filepath.Join(m.home, "review", "demo.json")); err == nil {
			texts["the state"] = m.state()
		}
		for where, text := range texts {
			for _, value := range []string{"Quillfeather", "heron", said, noise, word, email, total, totalAgain, accountText} {
				if strings.Contains(text, value) {
					t.Errorf("%s: %s holds %q:\n%s", name, where, value, text)
				}
			}
		}
	}
	m.says("noise", noise+" "+line)
	m.says("flag", "Quillfeather\tperson\nheron\tinternal\n[withheld]\tother\n")
	write(t, m.repo, email+".txt", line+"\n")
	write(t, m.repo, "b.txt", "x "+line+"\n"+word+"\n"+totalAgain+"\n")
	write(t, m.repo, "esc\x1b[2J.txt", line+"\n")
	git(t, m.repo, "add", "-A")
	git(t, m.repo, "commit", "-q", "-m", body)
	got := m.review()
	quiet("found in the tree", got, 1)
	if strings.Contains(got.out, "\x1b") || !strings.Contains(got.out, `"esc\x1b[2J.txt"@`) {
		t.Errorf("a control character of a name reaches the terminal: %q", got.out)
	}
	commit(t, m.repo, "c.txt", "y "+line+"\n")
	git(t, m.repo, "commit", "-q", "--allow-empty", "-m", body)
	quiet("found in commits", m.review(), 1)
	if !strings.Contains(m.state(), `"person"`) || !strings.Contains(m.state(), `"internal"`) {
		t.Errorf("the state lacks findings:\n%s", m.state())
	}

	commit(t, m.repo, "d.txt", "z "+line+"\n")
	for name, answer := range map[string]string{
		"prose":        said + " " + line,
		"unknown code": `{"findings":[{"block":1,"line":1,"code":"` + said + `"}]}`,
		"wrong place":  `{"findings":[{"block":77,"line":1,"code":"other","text":"` + line + `"}]}`,
	} {
		m.says("answer", answer)
		quiet(name, m.review(), 3)
	}
	m.says("exit", "1")
	quiet("failure", m.review(), 3)
	m.says("exit", "0")
	m.says("answer", `{"findings":[{"block":1,"line":1,"code":"other","why":"`+said+`"}],"say":"`+line+`"}`)
	quiet("more members", m.review(), 1)
}
