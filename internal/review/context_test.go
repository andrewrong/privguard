package review

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// prompts are what Run gives the model for what r added after seen.
func (r repo) prompts(seen string, contextLines, maxBytes int) []string {
	r.t.Helper()
	home := r.t.TempDir()
	var out []string
	opt := Options{Home: home, Name: "demo", Dir: r.dir, ContextLines: contextLines,
		MaxPromptBytes: maxBytes, MaxCalls: 1000,
		Ask: func(_ context.Context, prompt string) ([]byte, error) {
			out = append(out, prompt)
			return []byte(`{"findings":[]}`), nil
		}}
	st, err := openStore(home, opt.Name)
	if err != nil {
		r.t.Fatal(err)
	}
	st.Position = Position{Done: seen}
	err = st.save()
	st.close()
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := Run(context.Background(), opt); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// split are the new lines and the lines of context of a prompt.
func split(prompt string) (added, around []string) {
	_, material, _ := strings.Cut(prompt, "\nMATERIAL\n")
	for line := range strings.Lines(material) {
		switch number, _, _ := strings.Cut(line, " "); {
		case strings.HasSuffix(number, ":"):
			added = append(added, strings.TrimSpace(line))
		case strings.HasSuffix(number, "|"):
			around = append(around, strings.TrimSpace(line))
		}
	}
	return added, around
}

// covers: A4
func TestContextRespectsLimit(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	file := make([]string, 120)
	for i := range file {
		file[i] = fmt.Sprintf("old %d %s", i+1, strings.Repeat("o", 40))
	}
	seen := r.commit("seen", "a.txt", strings.Join(file, "\n")+"\n")
	// Twenty new lines apart from each other, and forty in a row.
	for i := 0; i < 20; i++ {
		file[i*4] = fmt.Sprintf("new %d", i)
	}
	for i := 80; i < 120; i++ {
		file[i] = fmt.Sprintf("new %d %s", i, strings.Repeat("n", 40))
	}
	r.commit("work", "a.txt", strings.Join(file, "\n")+"\n")

	for _, over := range []int{80, 150, 400, 700, 1000, 2500, 100_000} {
		t.Run(fmt.Sprintf("%d bytes of material", over), func(t *testing.T) {
			limit := len(instructions) + over
			var want []string
			plain := r.prompts(seen, 0, limit)
			for _, p := range plain {
				added, _ := split(p)
				want = append(want, added...)
			}
			var got []string
			context := 0
			prompts := r.prompts(seen, 3, limit)
			for i, p := range prompts {
				if len(p) > limit {
					t.Errorf("prompt %d has %d bytes, over %d", i+1, len(p), limit)
				}
				added, around := split(p)
				if len(added) == 0 {
					t.Errorf("prompt %d has nothing to judge:\n%s", i+1, p)
				}
				got = append(got, added...)
				context += len(around)
			}
			same(t, "new lines", got, want)
			if len(prompts) != len(plain) {
				t.Errorf("%d calls with context, %d without", len(prompts), len(plain))
			}
			if over == 100_000 && context == 0 {
				t.Error("no context although there is room")
			}
		})
	}

	// A later part of lines in a row has the end of the one before as context.
	t.Run("split", func(t *testing.T) {
		prompts := r.prompts(seen, 3, len(instructions)+1000)
		carried := false
		for i := 1; i < len(prompts); i++ {
			before, _ := split(prompts[i-1])
			_, around := split(prompts[i])
			last := strings.Replace(before[len(before)-1], ":", "|", 1)
			carried = carried || slices.Contains(around, last)
		}
		if !carried {
			t.Error("no part has the last line of the one before")
		}
	})
}
