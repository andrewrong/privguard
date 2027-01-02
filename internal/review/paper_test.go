package review

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// paper reads passages with a model that answers answer to every prompt, and
// returns the prompts too.
func paper(t *testing.T, maxBytes int, answer func(prompt string) (string, error), passages ...Passage) (PassageReading, []string) {
	t.Helper()
	var prompts []string
	got, err := ReadPassages(context.Background(), PassageRequest{
		Passages: passages, Terms: []string{j("zq", "vx")}, MaxPromptBytes: maxBytes,
		Ask: func(_ context.Context, prompt string) ([]byte, error) {
			prompts = append(prompts, prompt)
			a, err := answer(prompt)
			return []byte(a), err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return got, prompts
}

func nothing(string) (string, error) { return `{"findings":[]}`, nil }

// covers: A1
func TestPaperUsesReviewPrompt(t *testing.T) {
	t.Parallel()
	body := "one\nask " + j("zq", "vx") + " about it\nthree\r\n"
	r := newRepo(t)
	head := r.commit("subject", "a.txt", body)
	m := r.collect(Request{Full: true, Terms: []string{j("zq", "vx")}})
	want := r.batches(m, 100_000-len(instructions))
	if len(want) != 1 {
		t.Fatalf("%d batches", len(want))
	}
	_, prompts := paper(t, 100_000, nothing, Passage{Name: "a.txt", Lines: []string{"one", "ask " + j("zq", "vx") + " about it", "three\r"}})
	same(t, "prompts", prompts, []string{strings.ReplaceAll(want[0].prompt(), head[:8], "00000000")})
	if len(prompts) == 1 && !strings.HasPrefix(prompts[0], reviewedPrompt) {
		t.Errorf("the prompt does not start as reviewed:\n%q", prompts[0])
	}

	// The same limit cuts into the same batches.
	limit := len(instructions) + 70
	passages := []Passage{{Name: "a.txt", Lines: []string{strings.Repeat("a", 30), strings.Repeat("b", 30)}}}
	got, prompts := paper(t, limit, nothing, passages...)
	if len(prompts) != 2 || got.Batches != 2 {
		t.Errorf("%d prompts, %d batches, want 2", len(prompts), got.Batches)
	}
	for _, p := range prompts {
		if len(p) > limit {
			t.Errorf("a prompt has %d bytes, the limit is %d", len(p), limit)
		}
	}
	if len(got.Prompt) != 12 {
		t.Errorf("the hash of the prompt is %q", got.Prompt)
	}
}

// covers: A1
func TestPaperParsesLikeReview(t *testing.T) {
	t.Parallel()
	passages := []Passage{{Name: "a.txt", Lines: []string{"one", "two"}}, {Lines: []string{"subject"}}}
	for name, c := range map[string]struct {
		answer string
		err    error
		usable bool
	}{
		"findings":      {answer: `{"findings":[{"block":1,"line":2,"code":"person","why":"x"},{"block":2,"line":1,"code":"other"}]}`, usable: true},
		"fence":         {answer: "```json\n{\"findings\":[]}\n```"},
		"no list":       {answer: `{}`},
		"unknown code":  {answer: `{"findings":[{"block":1,"line":2,"code":"name"}]}`},
		"unknown place": {answer: `{"findings":[{"block":1,"line":2,"code":"person"},{"block":3,"line":1,"code":"person"}]}`},
		"no answer":     {err: errors.New("the command failed")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, _ := paper(t, 100_000, func(string) (string, error) { return c.answer, c.err }, passages...)
			none, answered := PassageLine{}, PassageLine{Answered: true}
			want := [][]PassageLine{{none, none}, {none}}
			failures := 1
			if c.usable {
				want = [][]PassageLine{{answered, {Answered: true, Code: "person"}}, {{Answered: true, Code: "other"}}}
				failures = 0
			}
			if !slices.EqualFunc(got.Lines, want, slices.Equal) {
				t.Errorf("lines %v, want %v", got.Lines, want)
			}
			if got.Batches != 1 || len(got.Failures) != failures {
				t.Errorf("%d batches, failures %v", got.Batches, got.Failures)
			}
		})
	}
}
