package coverage_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/andrewrong/privguard/internal/coverage"
)

// catchAll answers as a model that names every line with "catch-me" in it.
func catchAll(_ context.Context, prompt string) ([]byte, error) { return marking(prompt), nil }

var promptBlock = regexp.MustCompile(`^#(\d+) `)

func marking(prompt string) []byte {
	type finding struct {
		Block int    `json:"block"`
		Line  int    `json:"line"`
		Code  string `json:"code"`
	}
	findings := []finding{}
	_, material, _ := strings.Cut(prompt, "\nMATERIAL\n")
	block := 0
	for line := range strings.Lines(material) {
		if m := promptBlock.FindStringSubmatch(line); m != nil {
			block, _ = strconv.Atoi(m[1])
		} else if number, text, _ := strings.Cut(line, ": "); strings.Contains(text, "catch-me") {
			n, _ := strconv.Atoi(number)
			findings = append(findings, finding{block, n, "other"})
		}
	}
	out, err := json.Marshal(map[string]any{"findings": findings})
	if err != nil {
		panic(err)
	}
	return out
}

// paperCase is a case of the daily review.
func paperCase(id, typ, variant, text, value string) string {
	return "- {id: " + id + ", type: " + typ + ", variant: " + variant + `, text: "` + text + `", value: "` + value +
		`", exits: [review], want: known_miss}` + "\n"
}

// paperFiles are cases and invented everyday content.
func paperFiles(cases ...string) fstest.MapFS {
	fsys := files(cases...)
	fsys["normal/code.yaml"] = &fstest.MapFile{Data: []byte("kind: code\nfile: a.go\nlines:\n  - package a\n  - \"\"\n  - // catch-me too\n")}
	fsys["normal/commit.yaml"] = &fstest.MapFile{Data: []byte("kind: commit\nlines:\n  - tidy up\n")}
	return fsys
}

var today = time.Date(2000, 1, 2, 12, 0, 0, 0, time.UTC)

// paper runs the model paper and returns its exit status and what it printed.
func paper(t *testing.T, fsys fstest.MapFS, ask coverage.Ask) (int, string) {
	t.Helper()
	var out, errs strings.Builder
	code := coverage.ModelReport(context.Background(), fsys, coverage.RealChecks(), today, ask, &out, &errs)
	return code, out.String() + errs.String()
}

func holdsAll(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, want := range lines {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
}

// covers: A2
func TestModelPaperScores(t *testing.T) {
	t.Parallel()
	code, text := paper(t, paperFiles(
		paperCase("health-a", "health", "plain", "gran catch-me", "catch-me"),
		paperCase("health-b", "health", "chinese", "gran is unwell", "unwell"),
		paperCase("amount-a", "amount", "chinese", "paid catch-me", "catch-me"),
		// The line of the value is what counts.
		paperCase("amount-b", "amount", "plain", "about catch-me\\nseven coins", "seven coins"),
		"- {id: plain-note, type: path, variant: plain, normal: true, text: \"see the notes\", exits: [review]}\n",
	), catchAll)
	if code != 0 {
		t.Errorf("exit code %d", code)
	}
	holdsAll(t, text,
		"运行日期：2000-01-02\n", "批数：1\n",
		"## 按类型\n\n| 类型 | 送考 | 抓到 | 漏掉 | 没有结果 | 漏掉的题号 |\n",
		"| 金额和交易 | 2 | 1 | 1 | 0 | amount-b |\n",
		"| 家人和健康 | 2 | 1 | 1 | 0 | health-b |\n",
		"## 按变形\n\n| 变形 | 送考 | 抓到 | 漏掉 | 没有结果 | 漏掉的题号 |\n",
		"| 原样 | 2 | 1 | 1 | 0 | amount-b |\n",
		"| 中文写法 | 2 | 1 | 1 | 0 | health-b |\n",
		"## 正常内容\n\n送了 4 行，有回答 4 行，误报 1 行，没有结果 0 行。\n",
		"- code 第 3 行\n",
	)
	if !regexp.MustCompile(`提示词：[0-9a-f]{12}\n`).MatchString(text) {
		t.Errorf("no hash of the prompt in:\n%s", text)
	}
}

// What the rules withhold is not asked about: neither a case the daily review
// would not send, even its other lines, nor a line of normal content.
//
// covers: A5
func TestModelPaperWithheld(t *testing.T) {
	t.Parallel()
	fsys := paperFiles(
		oneCase("word", "contact", `["first half\nask zq", "vx catch-me"]`, `["zq", "vx"]`, "review", "blocked"),
		oneCase("stored", "vault-number", `["total 86", "42 catch-me"]`, `["86", "42"]`, "review", "known_miss"),
	)
	fsys["normal/commit.yaml"] = &fstest.MapFile{Data: []byte("kind: commit\nlines:\n  - tidy up\n  - [\"ask zq\", \"vx\"]\n")}
	var prompts strings.Builder
	code, text := paper(t, fsys, func(ctx context.Context, prompt string) ([]byte, error) {
		prompts.WriteString(prompt)
		return catchAll(ctx, prompt)
	})
	if code != 0 {
		t.Errorf("exit code %d\n%s", code, text)
	}
	for _, withheld := range []string{"zq" + "vx", "first half"} {
		if strings.Contains(prompts.String(), withheld) {
			t.Errorf("%q was sent", withheld)
		}
	}
	// A stored value is no rule of the live setting: it is asked about.
	holdsAll(t, text, "| 指纹库数字 | 1 | 1 | 0 | 0 |  |\n", "送了 3 行，")
	if strings.Contains(text, "联系方式") {
		t.Errorf("the withheld case is counted:\n%s", text)
	}
}

// A batch without a usable answer is no result: nothing of it is missed, and it
// is not without a false alarm.
//
// covers: A3
func TestModelPaperNoAnswer(t *testing.T) {
	t.Parallel()
	small := paperFiles(paperCase("health-a", "health", "plain", "gran catch-me", "catch-me"))
	for name, ask := range map[string]coverage.Ask{
		"no answer": func(context.Context, string) ([]byte, error) { return nil, errors.New("the command failed") },
		"timeout":   func(context.Context, string) ([]byte, error) { return nil, context.DeadlineExceeded },
		"format":    func(context.Context, string) ([]byte, error) { return []byte("all clear"), nil },
		"bad entry": func(context.Context, string) ([]byte, error) {
			return []byte(`{"findings":[{"block":1,"line":1,"code":"other"},{"block":99,"line":1,"code":"other"}]}`), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code, text := paper(t, small, ask)
			if code != 2 {
				t.Errorf("exit code %d, want 2", code)
			}
			holdsAll(t, text, "批数：1（没有结果 1 批）\n",
				"| 家人和健康 | 1 | 0 | 0 | 1 |  |\n",
				"送了 3 行，全部没有结果，误报行数不知道。\n",
				"## 没有结果的批次\n\n- batch 1: ")
		})
	}
	t.Run("one of two", func(t *testing.T) {
		t.Parallel()
		// Two cases that do not fit into one call together.
		long := strings.Repeat("so it is ", 13_000)
		code, text := paper(t, paperFiles(
			paperCase("health-a", "health", "plain", "catch-me "+long, "catch-me"),
			paperCase("health-b", "health", "plain", "second "+long, "second"),
		), func(ctx context.Context, prompt string) ([]byte, error) {
			if strings.Contains(prompt, "1: second ") {
				return nil, errors.New("the command failed")
			}
			return catchAll(ctx, prompt)
		})
		if code != 2 {
			t.Errorf("exit code %d, want 2", code)
		}
		holdsAll(t, text, "批数：2（没有结果 1 批）\n", "| 家人和健康 | 2 | 1 | 0 | 1 |  |\n",
			"送了 3 行，全部没有结果")
	})
}
