package main

import (
	"strings"
	"testing"
)

// textLog is a log with a value of most kinds; those a rule would refuse are
// assembled.
func textLog() string {
	return strings.Join([]string{
		"2031-07-19T08:30:15.123+08:00 INFO main.go:12 client 10." + "1.2.3:8080 mail " + email,
		"[19/Jul/2031:08:30:15 +0800] GET https:" + "//bob:zq-made-up-7" + "@zqmail.zz/a from +86 139" + "-0000-0000",
		"order 81234567 paid $81,234.56 id 1b4e28ba-2fa1-11d2-883f-0016d3cca427 at 5a2b3c4d5e6f",
		"upstream db.zqmail" + ".zz:5432 v1.2.3 up, amount=-81234.5",
		"",
	}, "\n")
}

// covers: A7
func TestFakeTextOutputPassesCheckPush(t *testing.T) {
	t.Parallel()
	log := textLog()
	out := runFake(t, log, "--text")
	if out.code != 0 {
		t.Fatalf("fake --text: exit %d\n%s", out.code, out.err)
	}
	if strings.Count(out.out, "\n") != strings.Count(log, "\n") || !strings.HasPrefix(out.out, "2000-01-01T00:00:00.000+00:00 INFO main.go:12 client ") {
		t.Errorf("the text around the values changed:\n%s", out.out)
	}
	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	commit(t, repo, "testdata/real.txt", log)
	checkPush(t, repo, home).want(t, "the real log", 1)

	repo = newRepo(t)
	commit(t, repo, "testdata/sample.txt", out.out)
	checkPush(t, repo, home).want(t, "check-push", 0)

	dir := t.TempDir()
	write(t, dir, "in.jsonl", log) // the name does not make it JSONL
	if named := invoke(t, dir, "", nil, "fake", "--seed", "1", "--text", "in.jsonl"); named != out {
		t.Errorf("a file: %+v, want %+v", named, out)
	}
}

// covers: A6
func TestFakeTextRefusesWhatRemains(t *testing.T) {
	t.Parallel()
	path := "/ho" + "me/zq/file"
	home := newHome(t, "version = 1\n", word+"\n")
	for name, c := range map[string]struct {
		text  string
		args  []string
		env   map[string]string
		value string
		want  string
	}{
		"rule":              {text: "n 48213\n\nopen " + path + "\n", value: path, want: "line 3: abs-path"},
		"word":              {text: "n 48213\nby " + word + "\n", args: []string{"--home", home}, value: word, want: "line 2: owner-literal"},
		"word by variable":  {text: "by " + word + "\n", env: map[string]string{homeEnv: home}, value: word, want: "line 1: owner-literal"},
		"replaced and left": {text: "n 48213\nerr48213\n", value: "48213", want: "line 2: number"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"fake", "--text", "--seed", "1", "-"}, c.args...)
			got := invoke(t, t.TempDir(), c.text, c.env, args...)
			got.want(t, "refused", 1, c.want)
			if got.out != "" || strings.Contains(got.err, c.value) || strings.Contains(got.err, "--keep") {
				t.Errorf("output %q, error %q", got.out, got.err)
			}
		})
	}
	t.Run("no words list", func(t *testing.T) {
		got := invoke(t, t.TempDir(), "by "+word+"\n", nil, "fake", "--text", "--seed", "1", "-")
		if got.code != 0 || got.out != "by "+word+"\n" {
			t.Errorf("%+v", got)
		}
	})
	t.Run("broken home", func(t *testing.T) {
		got := invoke(t, t.TempDir(), "n 1\n", nil, "fake", "--text", "--seed", "1", "--home", t.TempDir(), "-")
		got.want(t, "broken home", 2, "config.toml")
		if got.out != "" {
			t.Errorf("output %q", got.out)
		}
	})
	t.Run("not UTF-8", func(t *testing.T) {
		got := runFake(t, "Zorptown\xff\n", "--text")
		got.want(t, "not UTF-8", 2, "UTF-8")
		if got.out != "" || strings.Contains(got.err, "Zorp") {
			t.Errorf("output %q, error %q", got.out, got.err)
		}
	})
	runFake(t, strings.Repeat("x", maxText+1), "--text").want(t, "too large", 2, "over 16777216 bytes")
}

// covers: A8
func TestFakeTextUsageAndNotice(t *testing.T) {
	t.Parallel()
	got := runFake(t, "by Zorptown 48213\n", "--text")
	got.want(t, "text", 0, "names of persons", "words list", "does not make")
	if got.out != "by Zorptown 990000001\n" {
		t.Errorf("output %q", got.out)
	}
	if plain := runFake(t, `{"a":1}`); plain.err != "" {
		t.Errorf("the notice is not only for texts: %q", plain.err)
	}
	for name, args := range map[string][]string{
		"jsonl":             {"--text", "--jsonl"},
		"keep":              {"--text", "--keep", "a"},
		"out":               {"--text", "--out", "a.fake.json"},
		"check":             {"--text", "--check"},
		"home without text": {"--home", "x"},
	} {
		got := runFake(t, "48213\n", args...)
		got.want(t, name, 2, "usage", "fake --text --seed N")
		if got.out != "" {
			t.Errorf("%s: output %q", name, got.out)
		}
	}
}
