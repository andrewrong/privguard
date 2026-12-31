package privguard

import (
	"slices"
	"strings"
	"testing"
)

const curlMarker = "[redacted:" + curlKind + "]"

// covers: A5
func TestCurlPasswordForms(t *testing.T) {
	t.Parallel()
	password := shellPassword("Ab2c")
	user := j("admin:", password)
	cu := j("cu", "rl ")
	// curlIs: line holds one curl password, and only it is masked.
	curlIs := func(t *testing.T, line, want string) {
		t.Helper()
		if got := scanKinds(t, Config{}, line); !slices.Equal(got, []string{curlKind}) {
			t.Errorf("%q: got %v", line, got)
		}
		if got := Redact(line); got != want {
			t.Errorf("%q: redacted to %q, want %q", line, got, want)
		}
	}
	t.Run("special characters", func(t *testing.T) {
		t.Parallel()
		for _, c := range []string{"!", "%", "^", "*", "+", "=", "?", "~", ":", "/", "[", "]"} {
			for _, password := range []string{
				j("Zq7w", c, "Vx3n", "Rk9t"),
				j("Zq7wVx3n", "Rk9t", c),
			} {
				curlIs(t, j(cu, "-u admin:", password, " https://example.com/a"), j(cu, "-u ", curlMarker, " https://example.com/a"))
			}
		}
	})
	t.Run("inside quotes, JSON and backticks", func(t *testing.T) {
		t.Parallel()
		for _, around := range [][2]string{
			{`sh -c '`, `'`},
			{`sh -c "`, `"`},
			{`{"cmd": "`, `"}`},
			{"run `", "` now"},
		} {
			curlIs(t, j(around[0], cu, "-u ", user, around[1]), j(around[0], cu, "-u ", curlMarker, around[1]))
		}
		curlIs(t, j(`sh -c "`, cu, "-u '", user, `'"`), j(`sh -c "`, cu, "-u ", curlMarker, `"`))
		curlIs(t, j(`{"cmd": "`, cu, `-u \"`, user, `\""}`), j(`{"cmd": "`, cu, `-u `, curlMarker, `"}`))
	})
	t.Run("flags written together", func(t *testing.T) {
		t.Parallel()
		for _, flag := range []string{"-su ", "-sSku ", "-su", "-fsSLu="} {
			curlIs(t, j(cu, flag, user, " https://example.com/a"), j(cu, flag, curlMarker, " https://example.com/a"))
		}
		// The first "u" of the cluster takes what follows as its value.
		curlIs(t, j(cu, "-uubuntu:", password), j(cu, "-u", curlMarker))
	})
	t.Run("punctuation behind", func(t *testing.T) {
		t.Parallel()
		for _, after := range []string{">", "<", ",", `\`, "#", ">out", ", x"} {
			curlIs(t, j(cu, "-u ", user, after), j(cu, "-u ", curlMarker, after))
		}
	})
	t.Run("continued lines", func(t *testing.T) {
		t.Parallel()
		for name, before := range map[string]string{
			"one line":   j(cu, `https://example.com/a \`),
			"two lines":  j(cu, "-s \\\n  https://example.com/a \\"),
			"with CR":    j(cu, "https://example.com/a \\\r"),
			"flag first": j(`x=$(`, cu, `\`),
		} {
			for _, flag := range []string{"  -u ", "-u ", "\t--user ", "  -su "} {
				text := before + "\n" + flag + user
				sc := defaultScanner()
				got := sc.ScanText("run.sh", text)
				if len(got) != 1 || got[0].Kind != curlKind || got[0].Line != strings.Count(text, "\n")+1 {
					t.Errorf("%s, %q: got %v", name, flag, got)
				}
				want := before + "\n" + flag + curlMarker
				if out := sc.Redact(text); out != want {
					t.Errorf("%s, %q: redacted to %q", name, flag, out)
				}
				masker, err := NewMasker(nil)
				if err != nil {
					t.Fatal(err)
				}
				if out, _ := masker.Mask(text); strings.Contains(out, password) {
					t.Errorf("%s, %q: Mask leaves the password", name, flag)
				}
				lines, err := NewLineRedactor(nil)
				if err != nil {
					t.Fatal(err)
				}
				if out, _ := lines.Redact(text); strings.Contains(out, password) {
					t.Errorf("%s, %q: the line stays", name, flag)
				}
				withheld := sc.Withheld(CommittedText{Path: "run.sh", Lines: textLines(text + "\n")})
				if !withheld[len(withheld)-1] {
					t.Errorf("%s, %q: the line is not withheld", name, flag)
				}
			}
		}
		for name, text := range map[string]string{
			"no backslash":         j(cu, "https://example.com/a\n  -u ", user),
			"no curl":              j("make \\\n  -u ", user),
			"an escaped backslash": j(cu, `https://example.com/a \\`, "\n  -u ", user),
			"the command ended":    j(cu, "https://example.com/a \\\n  -s\nmake -u ", user),
		} {
			if got := Redact(text); got != text {
				t.Errorf("%s: redacted to %q", name, got)
			}
		}
	})
	t.Run("a push of the continued line alone", func(t *testing.T) {
		t.Parallel()
		before := j(cu, "-s \\\n  -H 'Accept: text/plain' \\\n  -o out.txt \\\n")
		r := pushRepo(t, map[string]string{"run.sh": before + "  https://example.com/a\n"})
		r.commit("password", noreplyAddr, map[string]string{"run.sh": before + "  -u " + user + "\n"})
		err := r.push(PushCheck{}, r.line("refs/heads/main", r.rev("origin/main")))
		if err == nil {
			t.Fatal("the push passes")
		}
		wantFindings(t, err, "run.sh", ":4: "+curlKind)
	})
}
