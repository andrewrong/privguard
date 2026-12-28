package main

import (
	"fmt"
	"strings"
	"testing"
)

// numbered is the lines "row1" to "row<n>" of a file.
func numbered(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("row%d", i+1)
	}
	return out
}

func joined(lines []string) string { return strings.Join(lines, "\n") + "\n" }

// material is what follows the instructions in the prompt of one call.
func (m model) material(call int) string {
	m.t.Helper()
	_, material, ok := strings.Cut(m.got("prompt", call), "\nMATERIAL\n")
	if !ok {
		m.t.Fatalf("prompt %d has no material", call)
	}
	return material
}

// covers: A1
func TestReviewSendsContextLines(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	lines := numbered(30)
	commit(t, m.repo, "b.txt", joined(lines))
	m.review().want(t, "first", 0)
	// Two lines near each other, one far from them.
	lines[9], lines[13], lines[27] = "new10", "new14", "new28"
	commit(t, m.repo, "b.txt", joined(lines))
	m.review().want(t, "changed", 0)
	want := "#1 commit message (commit " + short(t, m.repo, "HEAD") + ")\n1: work\n" +
		"#2 file b.txt (commit " + short(t, m.repo, "HEAD") + ")\n" +
		"7| row7\n8| row8\n9| row9\n10: new10\n11| row11\n12| row12\n13| row13\n14: new14\n15| row15\n16| row16\n17| row17\n" +
		"25| row25\n26| row26\n27| row27\n28: new28\n29| row29\n30| row30\n"
	if got := m.material(2); got != want {
		t.Errorf("material:\n%s\nwant\n%s", got, want)
	}
	if prompt := m.got("prompt", 2); !strings.Contains(prompt, `"<line>| <text>" is context`) {
		t.Errorf("the instructions say nothing of context:\n%s", prompt)
	}
}

// covers: A5
func TestReviewResumesOldPositionWithContext(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	commit(t, m.repo, "b.txt", "top\n")
	done := m.head()
	commit(t, m.repo, "b.txt", "top\nnew2\nnew3\nnew4\nnew5\n")
	// As a privguard without context lines stored it: the commit message and
	// two lines of the file were read.
	write(t, m.home, "review/demo.json", `{"version":1,"position":{"done":"`+done+`","target":"`+m.head()+
		`","block":1,"line":2},"findings":[]}`)
	m.review().want(t, "resumed", 0)
	want := "#2 file b.txt (commit " + short(t, m.repo, "HEAD") + ")\n1| top\n2| new2\n3| new3\n4: new4\n5: new5\n"
	if got := m.material(1); got != want {
		t.Errorf("material:\n%s\nwant\n%s", got, want)
	}
	if at, target := m.position(); at != m.head() || target != "" || m.calls() != 1 {
		t.Errorf("position %s, %s after %d calls", at, target, m.calls())
	}
}

// covers: A6
func TestReviewContextLinesConfig(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		setting string
		want    string // the lines of the file in the material
	}{
		"none":     {"context_lines = 0", "3: new3\n"},
		"one":      {"context_lines = 1", "2| row2\n3: new3\n4| row4\n"},
		"the most": {"context_lines = 20", "1| row1\n2| row2\n3: new3\n4| row4\n5| row5\n6| row6\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newModel(t, c.setting)
			lines := numbered(6)
			commit(t, m.repo, "b.txt", joined(lines))
			m.review().want(t, "first", 0)
			lines[2] = "new3"
			commit(t, m.repo, "b.txt", joined(lines))
			m.review().want(t, "changed", 0)
			_, file, _ := strings.Cut(m.material(2), "#2 file b.txt (commit "+short(t, m.repo, "HEAD")+")\n")
			if file != c.want {
				t.Errorf("lines of the file:\n%s\nwant\n%s", file, c.want)
			}
			if none := c.setting == "context_lines = 0"; none == strings.Contains(m.got("prompt", 2), "is context") {
				t.Errorf("instructions on context:\n%s", m.got("prompt", 2))
			}
		})
	}
	t.Run("out of range", func(t *testing.T) {
		t.Parallel()
		m := newModel(t)
		for _, setting := range []string{"context_lines = -1", "context_lines = 21"} {
			write(t, m.home, "config.toml", registered(m.repo, "public", "")+m.section(setting))
			m.review().want(t, setting, 2, "context_lines", "0 to 20")
		}
		if m.calls() != 0 {
			t.Errorf("the command was started %d times", m.calls())
		}
	})
}

// covers: A2
func TestReviewWithholdsContextLines(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.withVault()
	begin := strings.Join([]string{"-----BEGIN ", "PRIVATE KEY-----"}, "")
	// The first line of the key is far above the context of the new line.
	key := []string{begin, "body1", "body2", "body3", "body4", "body5", "body6", "body7", "body8"}
	around := []string{"mail " + email, "by " + word, "total " + totalAgain, "plain"}
	amount := "amount: " + strings.Join([]string{"73", "519"}, "")
	write(t, m.repo, "key.txt", joined(key))
	write(t, m.repo, "b.txt", joined(around))
	commit(t, m.repo, "testdata/c.txt", amount+"\n")
	m.review().want(t, "first", 0)
	write(t, m.repo, "key.txt", joined(append(key, "new")))
	write(t, m.repo, "b.txt", joined(append(around, "new")))
	commit(t, m.repo, "testdata/c.txt", amount+"\nnew\n")
	m.review().want(t, "changed", 0)

	of := " (commit " + short(t, m.repo, "HEAD") + ")\n"
	want := "#1 commit message" + of + "1: work\n" +
		"#2 file b.txt" + of + "2| [withheld]\n3| [withheld]\n4| plain\n5: new\n" +
		"#3 file key.txt" + of + "7| [withheld]\n8| [withheld]\n9| [withheld]\n10: [withheld]\n" +
		"#4 file testdata/c.txt" + of + "1| [withheld]\n2: new\n"
	if got := m.material(2); got != want {
		t.Errorf("material:\n%s\nwant\n%s", got, want)
	}

	// The line with the address is now one of the context.
	write(t, m.repo, "b.txt", joined(append([]string{"new"}, around...)))
	git(t, m.repo, "commit", "-q", "-am", "work")
	m.review().want(t, "above", 0)
	if got := m.material(3); !strings.Contains(got, "\n1: new\n2| [withheld]\n3| [withheld]\n4| [withheld]\n") {
		t.Errorf("material:\n%s", got)
	}
}

// covers: A3
func TestReviewIgnoresFindingOnContext(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	commit(t, m.repo, "b.txt", "row1\nrow2\n")
	m.review().want(t, "first", 0)
	commit(t, m.repo, "b.txt", "row1\nrow2\nnew3\n")
	// Block 1 is the commit message; lines 1 and 2 of block 2 are context.
	m.says("answer", `{"findings":[{"block":2,"line":1,"code":"person"},`+
		`{"block":2,"line":3,"code":"account"},{"block":2,"line":2,"code":"other"}]}`)
	got := m.review()
	got.want(t, "findings on context", 1, "b.txt@"+short(t, m.repo, "HEAD")+":3: account", "1 suspicious")
	if strings.Contains(got.out, ":1: ") || strings.Contains(got.out, ":2: ") {
		t.Errorf("a line of context is reported:\n%s", got.out)
	}
	if done, _ := m.position(); done != m.head() {
		t.Errorf("position %s, HEAD is %s", done, m.head())
	}
}
