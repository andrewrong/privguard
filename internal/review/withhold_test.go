package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/vault"
)

// knownValue is the finder of a config directory whose one vault holds value.
func knownValue(t *testing.T, value string) privguard.ValueFinder {
	t.Helper()
	home := t.TempDir()
	config := "version = 1\n[[vault]]\nname = \"example\"\ncommand = [\"none\"]\n"
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(home, "example")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := v.Add(time.Unix(0, 0), []vault.Value{{Category: "total", Text: value}}); err != nil || res.Added != 1 {
		t.Fatalf("fill the vault: %+v, %v", res, err)
	}
	finder, err := privguard.LoadVault(home)
	if err != nil {
		t.Fatal(err)
	}
	return finder
}

// covers: A3
func TestFlaggedLinesAreWithheld(t *testing.T) {
	t.Parallel()
	stored := j("86421", "35.7")
	address := j("qa", "@", "zqmail", ".", "zz")
	markers := " " + j("privguard:", "allow why") + " " + j("gitleaks:", "allow") + " " + j("privguard:", "computed")
	flagged := map[string]string{
		"word":           "by zqmarmot",
		"fingerprint":    "total $8,642,135.70",
		"identity":       "to " + address,
		"secret":         "use " + j("gh", "p_", "R7kQ2mX9vL4tP8wZ", "3bN6cD1fG5hJ0sA2", "yU9a"),
		"password":       j("pass", "word") + ` = "` + j("q7Zr0", "Xk2Lm9") + `"`,
		"advisory":       `api_key = "` + j("xK9mP2vQ7rT4wY8z", "A3bC6dE1fG5hJ0nL", "2sU9tV4wX7yZ") + `"`,
		"precise amount": "amount: " + j("73", "519"),
	}
	r := newRepo(t)
	seen := r.commit("seen")
	r.commit("allow", ".privguard/allow.yaml", "reasons:\n  - id: why\n    why: a reason\n")
	req := Request{From: Position{Done: seen}, Terms: []string{"ZQmarmot"}, Vault: knownValue(t, stored)}
	for name, line := range flagged {
		t.Run(name, func(t *testing.T) {
			req.From.Done = r.git("rev-parse", "HEAD")
			r.commit("subject\n\n"+line, "testdata/"+strings.ReplaceAll(name, " ", "-")+".txt",
				"before\n"+line+"\n"+line+markers+"\nafter\n")
			got := r.collect(req)
			var message, file []string
			for _, b := range got.Blocks {
				for _, l := range b.Lines {
					if b.Message {
						message = append(message, l.Text)
					} else {
						file = append(file, l.Text)
					}
				}
			}
			same(t, "file", file, []string{"before", "[withheld]", "[withheld]", "after"})
			// An amount is only an indication of real data in test data.
			if name != "precise amount" {
				same(t, "message", message, []string{"subject", "", "[withheld]"})
			}
		})
	}
	t.Run("file name", func(t *testing.T) {
		req.From.Done = r.git("rev-parse", "HEAD")
		r.commit("names", "to-"+address+"/a.txt", "x\n", "zqmarmot.bin", "\x00", "plain.bin", "\x00")
		m := r.collect(req)
		same(t, "lines", lines(m), []string{"message:1:names", "[withheld name]:1:x"})
		same(t, "binary", m.Binary, []string{"plain.bin", "[withheld name]"})
	})
	t.Run("forbidden file", func(t *testing.T) {
		req.From.Done = r.git("rev-parse", "HEAD")
		r.commit("env", ".env", "MODE=x\nplain\n", "app.py", "plain\n")
		same(t, "lines", lines(r.collect(req)),
			[]string{"message:1:env", ".env:1:[withheld]", ".env:2:[withheld]", "app.py:1:plain"})
	})
}
