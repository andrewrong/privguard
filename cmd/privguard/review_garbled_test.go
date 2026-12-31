package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// garbledAnswers are the bad answers of TestParseAnswerRefusesGarbledCases in
// internal/review, which a test file of this package cannot import. Block 1 is
// the message, block 2 the file.
func garbledAnswers() map[string]string {
	entry := func(place, code string) string { return `{"findings":[{` + place + `,"code":"` + code + `"}]}` }
	return map[string]string{
		"no output":      " ",
		"prose":          "Nothing to report.",
		"code fence":     "```json\n{\"findings\":[]}\n```",
		"text after it":  `{"findings":[]} done`,
		"a list":         `[]`,
		"null":           `null`,
		"no findings":    `{"result":[]}`,
		"findings null":  `{"findings":null}`,
		"findings twice": `{"findings":[{"block":2,"line":1,"code":"other"}],"findings":[]}`,
		"other case":     `{"Findings":[]}`,
		"wrong type":     `{"findings":[{"block":"2","line":1,"code":"other"}]}`,
		"empty entry":    `{"findings":[{}]}`,
		"no code":        `{"findings":[{"block":2,"line":1}]}`,
		"unknown code":   entry(`"block":2,"line":1`, "zqsecret"),
		"unknown block":  entry(`"block":3,"line":1`, "other"),
		"block zero":     entry(`"block":0,"line":1`, "other"),
		"unknown line":   entry(`"block":2,"line":2`, "other"),
		"line zero":      entry(`"block":2,"line":0`, "other"),
	}
}

// Every bad answer goes through the whole command. The position stays after
// each, so one repository serves them all.
func TestReviewEveryGarbledAnswerWholeCommand(t *testing.T) {
	// covers: A1
	t.Parallel()
	m := newModel(t)
	m.review().want(t, "first", 0)
	done := m.head()
	commit(t, m.repo, "b.txt", "two\n")
	answers := garbledAnswers()
	for _, name := range slices.Sorted(maps.Keys(answers)) {
		m.says("answer", answers[name])
		got := m.review()
		m.failed(name, got, done, "not finished")
		if strings.Contains(got.out, "b.txt") || strings.Contains(got.out+got.err, "zqsecret") {
			t.Errorf("%s: the bad answer is used:\n%s%s", name, got.out, got.err)
		}
	}
}

// A kind added to the table of the function that reads the answer has to be
// added to the one here too.
func TestReviewEveryGarbledAnswerWholeCommandSameKinds(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "../../internal/review/answer_test.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var theirs []string
	ast.Inspect(file, func(n ast.Node) bool {
		if f, ok := n.(*ast.FuncDecl); ok {
			return f.Name.Name == "TestParseAnswerRefusesGarbledCases"
		}
		table, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if _, ok := table.Type.(*ast.MapType); !ok {
			return true
		}
		for _, element := range table.Elts {
			key := element.(*ast.KeyValueExpr).Key.(*ast.BasicLit)
			name, err := strconv.Unquote(key.Value)
			if err != nil {
				t.Fatal(err)
			}
			theirs = append(theirs, name)
		}
		return false
	})
	slices.Sort(theirs)
	if ours := slices.Sorted(maps.Keys(garbledAnswers())); !slices.Equal(ours, theirs) {
		t.Errorf("the kinds here:\n%q\nin internal/review:\n%q", ours, theirs)
	}
}
