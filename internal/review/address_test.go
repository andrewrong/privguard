package review

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

const ownOrigin = "https://example.com/zqacct/zqtool.git"

// sent runs a review of r and returns the material of its only call.
func (r repo) sent(home string, terms []string, answer string, with ...func(*Options)) (string, Result) {
	r.t.Helper()
	var materials []string
	opt := Options{Home: home, Name: "demo", Dir: r.dir,
		ContextLines: 2, Terms: terms, MaxPromptBytes: 100_000, MaxCalls: 4,
		Ask: func(_ context.Context, prompt string) ([]byte, error) {
			_, material, _ := strings.Cut(prompt, "\nMATERIAL\n")
			materials = append(materials, material)
			return []byte(answer), nil
		}}
	for _, change := range with {
		change(&opt)
	}
	res, err := Run(context.Background(), opt)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(materials) != 1 {
		r.t.Fatalf("%d calls", len(materials))
	}
	return materials[0], res
}

// full starts over with the whole tree.
func full(o *Options) { o.Full = true }

// given fails unless material holds each of lines as a whole line.
func given(t *testing.T, material string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !strings.Contains("\n"+material, "\n"+line+"\n") {
			t.Errorf("the material lacks the line %q:\n%s", line, material)
		}
	}
}

// covers: A1
func TestOwnAddressOwnerReplaced(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.git("remote", "add", "origin", ownOrigin)
	const file = "// example.com/zqacct/zqtool\none\n" +
		"import \"example.com/zqacct/zqtool/pkg\" // zqacct keeps example.com/zqacct/zqtool\n"
	r.commit("seen", "a.go", file)
	home := t.TempDir()
	first, _ := r.sent(home, nil, `{"findings":[]}`) // the whole tree
	given(t, first,
		`1: // example.com/owner/zqtool`,
		`3: import "example.com/owner/zqtool/pkg" // zqacct keeps example.com/owner/zqtool`)

	// A new line, a line of context and a commit message.
	r.commit("see example.com/zqacct/zqtool", "a.go", file+"var u = \"https://example.com/zqacct/zqtool\"\n")
	next, _ := r.sent(home, nil, `{"findings":[]}`)
	given(t, next,
		`1: see example.com/owner/zqtool`,
		`3| import "example.com/owner/zqtool/pkg" // zqacct keeps example.com/owner/zqtool`,
		`4: var u = "https://example.com/owner/zqtool"`)
}

// covers: A5
func TestOwnAddressKeepsWithholding(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.git("remote", "add", "origin", ownOrigin)
	mail := j("qa", "@", "zqmail", ".", "zz")
	r.commit("seen", "a.txt", strings.Join([]string{
		"example.com/zqacct/zqtool is kept by zqterm",
		"example.com/zqacct/zqtool " + mail,
		"example.com/zqacct/zqtool",
		"",
	}, "\n"))
	material, _ := r.sent(t.TempDir(), []string{"zqterm"}, `{"findings":[]}`)
	given(t, material, "1: [withheld]", "2: [withheld]", "3: example.com/owner/zqtool")

	// The account itself is a word of the owner.
	material, _ = r.sent(t.TempDir(), []string{"zqacct"}, `{"findings":[]}`)
	given(t, material, "1: [withheld]", "2: [withheld]", "3: [withheld]")
}

// covers: A6
func TestOwnAddressKeepsFindingIDs(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.commit("seen", "a.txt", "example.com/zqacct/zqtool/one\nexample.com/zqacct/zqtool/two\n")
	const answer = `{"findings":[{"block":1,"line":1,"code":"other"},{"block":1,"line":2,"code":"other"}]}`
	home := t.TempDir()
	// Without an origin nothing is replaced.
	_, plain := r.sent(home, nil, answer)
	if len(plain.Open) != 2 {
		t.Fatalf("findings: %v", plain.Open)
	}
	if err := Dismiss(home, "demo", []string{plain.Open[0].ID}); err != nil {
		t.Fatal(err)
	}

	r.git("remote", "add", "origin", ownOrigin)
	// The same tree again, as --full reads it: the position is forgotten.
	r.commit("again")
	material, replaced := r.sent(home, nil, answer, full)
	given(t, material, "1: example.com/owner/zqtool/one", "2: example.com/owner/zqtool/two")
	if !slices.Equal(replaced.Open, plain.Open[1:]) {
		t.Errorf("findings: %v, want %v", replaced.Open, plain.Open[1:])
	}
}

// covers: A2
func TestOtherAddressesKept(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.git("remote", "add", "origin", ownOrigin)
	// Each line is the own address, or one that only looks like it.
	replaced := map[string]string{}
	for _, c := range [][2]string{
		{"example.com/zqacct/zqtool", "example.com/owner/zqtool"},
		{"example.com:zqacct/zqtool.git", "example.com:owner/zqtool.git"},
		{"Example.COM/ZqAcct/ZQTool", "Example.COM/owner/ZQTool"},
		{`"example.com/zqacct/zqtool"`, `"example.com/owner/zqtool"`},
		{"'example.com/zqacct/zqtool' and more", "'example.com/owner/zqtool' and more"},
		{"see example.com/zqacct/zqtool.", "see example.com/owner/zqtool."},
		{"(https://example.com/zqacct/zqtool), ok", "(https://example.com/owner/zqtool), ok"},
		{"example.com/zqacct/zqtool.GIT/info", "example.com/owner/zqtool.GIT/info"},
		{"见example.com/zqacct/zqtool的说明", "见example.com/owner/zqtool的说明"},
		{"example.com/zqacct/zqtool@v1.2.0", "example.com/owner/zqtool@v1.2.0"},
		{"xexample.com/zqacct/zqtool", ""},
		{"api.example.com/zqacct/zqtool", ""},
		{"my-example.com/zqacct/zqtool", ""},
		{"example.org/zqacct/zqtool", ""},
		{"example.com/zqacct2/zqtool", ""},
		{"example.com/zq/zqtool", ""},
		{"example.com/zqacct/zqtools", ""},
		{"example.com/zqacct/zqtool2", ""},
		{"example.com/zqacct/zqtool-web", ""},
		{"example.com/zqacct/zqtool_web", ""},
		{"example.com/zqacct/zqtool.web", ""},
		{"example.com/zqacct/zqtool.github", ""},
		{"example.com/zqacct/zqtool.git.bak", ""},
		{"example.com/zqacct/zqtool.git-old", ""},
		{"example.com/zqacct/other", ""},
		{"example.com/zqacct", ""},
		{"zqacct wrote zqacct/zqtool", ""},
	} {
		if c[1] == "" {
			c[1] = c[0]
		}
		replaced[c[0]] = c[1]
	}
	in := slices.Sorted(maps.Keys(replaced))
	r.commit("seen", "a.txt", strings.Join(in, "\n")+"\n")
	material, _ := r.sent(t.TempDir(), nil, `{"findings":[]}`)
	for i, line := range in {
		given(t, material, fmt.Sprintf("%d: %s", i+1, replaced[line]))
	}
}

// An owner whose words list holds "owner" still gets a review: putting the word
// in would make the last check refuse to send the line.
func TestOwnAddressKeptWhenOwnerIsAWord(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.git("remote", "add", "origin", ownOrigin)
	r.commit("seen", "a.txt", "example.com/zqacct/zqtool\n")
	material, _ := r.sent(t.TempDir(), []string{"owner"}, `{"findings":[]}`)
	given(t, material, "1: example.com/zqacct/zqtool")
}
