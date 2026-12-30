package review

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseAnswerRefusesGarbledCases(t *testing.T) {
	// covers: A3
	t.Parallel()
	// Block 1 is a message, block 2 a file; each has one line.
	message := Block{Number: 1, Commit: strings.Repeat("1", 40), Message: true, Lines: []Line{{Number: 1, Text: "work"}}}
	file := Block{Number: 2, Commit: message.Commit, Name: "b.txt", Lines: []Line{{Number: 1, Text: "two"}}}
	m := Material{Blocks: []Block{message, file}, End: Position{Done: message.Commit}}
	batch, more := m.batch(Position{}, 1000, 0)
	if !more || len(batch.newLines()) != 2 {
		t.Fatalf("batch: %v, %q", more, batch.Text)
	}
	entry := func(place, code string) string { return `{"findings":[{` + place + `,"code":"` + code + `"}]}` }
	for name, answer := range map[string]string{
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
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := batch.parseAnswer([]byte(answer))
			if !errors.Is(err, errUnusable) && !errors.Is(err, errEntry) {
				t.Errorf("the answer is not refused: %v", err)
			}
			if len(found) != 0 {
				t.Errorf("the bad answer is used: %d finding(s)", len(found))
			}
			// The model is at fault when it answers the same about the built-in
			// material: this error is what the run fails with and prints.
			r := run{opt: Options{Ask: func(context.Context, string) ([]byte, error) { return []byte(answer), nil }}}
			failure := r.probe(context.Background())
			if failure == nil || !strings.Contains(failure.Error(), "the model") {
				t.Fatalf("no failure of the model: %v", failure)
			}
			if said := failure.Error() + " " + errorText(err); strings.Contains(said, "zqsecret") {
				t.Errorf("the answer is repeated: %s", said)
			}
		})
	}

	// What is valid in a bad answer is kept.
	found, err := batch.parseAnswer([]byte(`{"findings":[{"block":2,"line":1,"code":"other"},{"block":2,"line":9,"code":"other"}]}`))
	if !errors.Is(err, errEntry) || len(found) != 1 || found[0].block.Name != "b.txt" || found[0].line.Number != 1 {
		t.Errorf("one good, a bad: %d finding(s), %v", len(found), err)
	}
	// Members that were not asked for do no harm.
	found, err = batch.parseAnswer([]byte(`{"findings":[{"block":2,"line":1,"code":"other","reason":"zqsecret"}],"note":"zqsecret"}`))
	if err != nil || len(found) != 1 || found[0].code != "other" {
		t.Errorf("more members than asked for: %d finding(s), %v", len(found), err)
	}
}

// errorText is the text of err, "" for nil.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
