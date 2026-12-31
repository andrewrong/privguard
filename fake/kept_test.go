package fake_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/fake"
)

// scanner is a Scanner with the words list of the caller. It honours allow
// markers, which Check must not.
func scanner(t *testing.T, words ...string) *privguard.Scanner {
	t.Helper()
	sc, err := privguard.New(privguard.Config{Literals: words, AllowReasons: []string{"testdata"}})
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestCheckRefusesDataLikeKeptValue(t *testing.T) {
	// covers: A3
	t.Parallel()
	opt := fake.Options{Keep: []string{"k"}, Scanner: scanner(t, "brambleton")}
	for name, value := range map[string]string{
		"digits": `"abc1"`, "number": `500`, "zero": `0`, "space": `"two words"`, "not ASCII": `"é"`,
		"long": `"` + strings.Repeat("a", 25) + `"`, "empty": `""`, "word of the caller": `"Brambleton"`,
		"escaped word":          `"\u0042rambleton"`,
		"word in an identifier": `"Brambleton_x"`,
	} {
		if got := refused(t, `{"k":`+value+`}`, opt); !slices.Equal(got, []string{"$.k"}) {
			t.Errorf("%s: problems %q", name, got)
		}
	}
	for _, value := range []string{`null`, `true`, `false`, `"open"`, `"` + strings.Repeat("a", 24) + `"`,
		`{"a":"open","b":[true,null,"shut"]}`, `[]`, `{}`} {
		if err := fake.Check([]byte(`{"k":`+value+`}`), opt); err != nil {
			t.Errorf("%s: %v", value, err)
		}
	}
	// A kept object or array is judged leaf by leaf.
	got := refused(t, `{"k":{"a":"open","b":["shut","two words",7]}}`, opt)
	if want := []string{"$.k.b[1]", "$.k.b[2]"}; !slices.Equal(got, want) {
		t.Errorf("problems %q, want %q", got, want)
	}
}

// The rules of the Scanner judge the whole data too, and no marker in it is
// honoured.
func TestCheckRefusesDataLikeKeptValueAnywhere(t *testing.T) {
	// covers: A3
	t.Parallel()
	mail := j("li", "@", "zqfirm", ".", "zz")
	marker := j("privguard:", "allow testdata ", "gitleaks:", "allow")
	for name, data := range map[string]string{
		"a word as a key":      `{"Brambleton":null}`,
		"a word as a kept key": `{"k":{"Brambleton":null}}`,
		"an address as a key":  `{"k":{"` + mail + `":true}}`,
		"digits in a kept key": `{"k":{"z4821":true}}`,
		"a marker":             `{"Brambleton":null,"` + marker + `":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			refused(t, data, fake.Options{Keep: keepOf(t, data), Scanner: scanner(t, "brambleton")})
		})
	}
	// Without a Scanner the built-in rules alone judge.
	if err := fake.Check([]byte(`{"k":"Brambleton"}`), fake.Options{Keep: []string{"k"}}); err != nil {
		t.Errorf("Check: %v", err)
	}
	// The words of the caller may stand in what is no value at all.
	opt := fake.Options{Scanner: scanner(t, "zqword")}
	if got := refused(t, `{"zqword":true}`, opt); len(got) != 1 || strings.Contains(got[0], "zqword") {
		t.Errorf("problems %q", got)
	}
}

// keepOf names "k" when the document has it.
func keepOf(t *testing.T, data string) []string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["k"]; ok {
		return []string{"k"}
	}
	return nil
}

// What no key or value holds alone is found in the whole data, and named by
// its line.
func TestCheckRefusesDataLikeKeptValueByLine(t *testing.T) {
	// covers: A3
	t.Parallel()
	data := "{\n  \"password\": \"FAKE-TEXT-123456 placeholder\"\n}\n"
	got := refused(t, data, fake.Options{Scanner: scanner(t, "password\": \"FAKE")})
	if !slices.Equal(got, []string{"line 2"}) {
		t.Errorf("problems %q", got)
	}
}
