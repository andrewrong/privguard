package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The test binary plays the model command when its first argument is modelArg;
// the second is a directory that says how to behave and keeps what it is given.
//
//	flag      lines "text<TAB>code": the answer names each line of the material
//	          that holds text
//	answer    is printed instead
//	garble    a text: no JSON is printed when the material holds it
//	bogus     a text: the answer also names a block that was not in the prompt
//	          when the material holds it
//	noise     is printed to standard error
//	exit      the exit status
//	fail-from the call from which on the exit status is 1
//	block     wait to be killed
//	silent    end with status 0 without a byte on standard output
//	prompt-N, files-N, env-N   standard input, working directory and
//	          environment of call N
const modelArg = "play-model"

func playModel(dir string) {
	said := func(name string) string {
		data, _ := os.ReadFile(filepath.Join(dir, name)) // most are not there
		return string(data)
	}
	keep := func(name string, call int, data string) {
		if os.WriteFile(filepath.Join(dir, name+"-"+strconv.Itoa(call)), []byte(data), 0o600) != nil {
			os.Exit(92)
		}
	}
	call := 1
	for said("env-"+strconv.Itoa(call)) != "" {
		call++
	}
	keep("env", call, strings.Join(os.Environ(), "\n"))
	prompt, err := io.ReadAll(os.Stdin)
	files, dirErr := os.ReadDir(".")
	if err != nil || dirErr != nil {
		os.Exit(93)
	}
	keep("prompt", call, string(prompt))
	keep("files", call, fmt.Sprint(files))
	_, _ = os.Stderr.WriteString(said("noise"))
	if said("block") != "" {
		block()
	}
	if from, err := strconv.Atoi(said("fail-from")); err == nil && call >= from {
		os.Exit(1)
	}
	if said("silent") != "" {
		os.Exit(0)
	}
	answer := said("answer")
	if answer == "" {
		answer = flagged(string(prompt), said("flag"))
		_, material, _ := strings.Cut(string(prompt), "\nMATERIAL\n")
		if text := said("bogus"); text != "" && strings.Contains(material, text) {
			answer = strings.Replace(answer, "[", `[{"block":99,"line":1,"code":"other"},`, 1)
			answer = strings.Replace(answer, "},]", "}]", 1)
		}
		if text := said("garble"); text != "" && strings.Contains(material, text) {
			answer = "zqprose from the model"
		}
	}
	_, _ = os.Stdout.WriteString(answer)
	code, _ := strconv.Atoi(said("exit")) // 0 when it is not there
	os.Exit(code)
}

// flagged is the answer that names the lines of prompt which hold a text of
// rules.
func flagged(prompt, rules string) string {
	type place struct {
		Block int    `json:"block"`
		Line  int    `json:"line"`
		Code  string `json:"code"`
	}
	found, block := []place{}, 0
	for line := range strings.Lines(prompt) {
		if rest, ok := strings.CutPrefix(line, "#"); ok {
			number, _, _ := strings.Cut(rest, " ")
			block, _ = strconv.Atoi(number)
			continue
		}
		number, text, _ := strings.Cut(line, ": ")
		n, err := strconv.Atoi(number)
		if err != nil || block == 0 {
			continue
		}
		for rule := range strings.Lines(rules) {
			if what, code, _ := strings.Cut(strings.TrimSpace(rule), "\t"); strings.Contains(text, what) {
				found = append(found, place{block, n, code})
			}
		}
	}
	answer, err := json.Marshal(map[string]any{"findings": found})
	if err != nil {
		os.Exit(94)
	}
	return string(answer)
}

// model is a model command and the repository and config directory it is for.
type model struct {
	t               *testing.T
	repo, home, dir string
}

// newModel is a private repository with one commit that is registered for
// reviews; more are lines of [review].
func newModel(t *testing.T, more ...string) model {
	t.Helper()
	m := model{t: t, repo: newRepo(t), dir: t.TempDir()}
	m.home = newHome(t, registered(m.repo, "private", "review = true\n")+m.section(more...), word+"\n")
	return m
}

// section is the table [review] that names m as the command.
func (m model) section(more ...string) string {
	m.t.Helper()
	self, err := os.Executable()
	if err != nil {
		m.t.Fatal(err)
	}
	command := fmt.Sprintf("command = ['%s', '%s', '%s']", self, modelArg, m.dir)
	return "[review]\n" + strings.Join(append([]string{command}, more...), "\n") + "\n"
}

// says sets one of the files that tell the model how to behave.
func (m model) says(name, text string) {
	m.t.Helper()
	write(m.t, m.dir, name, text)
}

// calls is how often the command was started.
func (m model) calls() int {
	m.t.Helper()
	names, err := filepath.Glob(filepath.Join(m.dir, "env-*"))
	if err != nil {
		m.t.Fatal(err)
	}
	return len(names)
}

// got is what the command was given in one call: "prompt", "files" or "env".
func (m model) got(what string, call int) string {
	m.t.Helper()
	return readFile(m.t, filepath.Join(m.dir, what+"-"+strconv.Itoa(call)))
}

func (m model) review(args ...string) result {
	m.t.Helper()
	return invoke(m.t, m.repo, "", nil, append([]string{"review", "--home", m.home}, args...)...)
}

// state is the stored state of the repository.
func (m model) state() string {
	m.t.Helper()
	return readFile(m.t, filepath.Join(m.home, "review", "demo.json"))
}

// position is the stored position.
func (m model) position() (done, target string) {
	m.t.Helper()
	var s struct{ Position struct{ Done, Target string } }
	if err := json.Unmarshal([]byte(m.state()), &s); err != nil {
		m.t.Fatal(err)
	}
	return s.Position.Done, s.Position.Target
}

func (m model) head() string { return git(m.t, m.repo, "rev-parse", "HEAD") }

func readFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
