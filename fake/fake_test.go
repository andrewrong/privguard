package fake_test

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

func mustFake(t *testing.T, input string, seed int64) string {
	t.Helper()
	out, err := fake.JSON([]byte(input), fake.Options{Seed: seed})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	return string(out)
}

// tokens lists the tokens of a document. With values unset, a string that is
// not empty and a number are only named by their type.
func tokens(t *testing.T, doc string, values bool) []string {
	t.Helper()
	dec := jsontext.NewDecoder(strings.NewReader(doc), jsontext.AllowDuplicateNames(true))
	var out []string
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("the document is not JSON: %v\n%s", err, doc)
		}
		kind, n := dec.StackIndex(dec.StackDepth())
		isKey := kind == '{' && n%2 == 1
		text := tok.String()
		switch {
		case isKey:
			text = "key " + text
		case values || tok.Kind() != '"' && tok.Kind() != '0':
		case tok.Kind() == '"' && text != "":
			text = "string"
		case tok.Kind() == '0' && strings.ContainsAny(text, ".eE"):
			text = "decimal"
		case tok.Kind() == '0':
			text = "integer"
		}
		out = append(out, text)
	}
}

func TestFakeKeepsStructure(t *testing.T) {
	// covers: A1
	t.Parallel()
	t.Run("nested", func(t *testing.T) {
		in := `{"zeta":{"b":[1,2.5,"x",null,true,[]],"a":{}},"alpha":[{"k":-1e3},{"k":"v"},[[0]]],` +
			`"$schema":"s","@type":"t","a.b c":"","k":1,"k":"twice","":false,"<&>":"m"}`
		out := mustFake(t, in, 1)
		if got, want := tokens(t, out, false), tokens(t, in, false); !slices.Equal(got, want) {
			t.Errorf("structure changed:\n got %q\nwant %q", got, want)
		}
	})
	t.Run("layout", func(t *testing.T) {
		out := mustFake(t, `{"b":[null,true,false,""],"a":{"d":{},"c":[]}}`, 1)
		want := `{
  "b": [
    null,
    true,
    false,
    ""
  ],
  "a": {
    "d": {},
    "c": []
  }
}
`
		if out != want {
			t.Errorf("got\n%s\nwant\n%s", out, want)
		}
	})
	t.Run("top level leaf", func(t *testing.T) {
		if out := mustFake(t, " null\n", 1); out != "null\n" {
			t.Errorf("got %q", out)
		}
	})
}

func TestFakeReplacesEveryLeaf(t *testing.T) {
	// covers: A1
	t.Parallel()
	in := `{"customer":"Zorptown Trading","active":true,"none":null,"empty":"","amount":88123.45,"count":0,` +
		`"list":["Quuxville",91827364,{"deep":"Zorptown Trading Ltd","small":-7,"blank":"  "}],"text_number":"77665.10"}`
	out := mustFake(t, in, 1)
	before, after := tokens(t, in, true), tokens(t, out, true)
	if len(before) != len(after) {
		t.Fatalf("%d tokens became %d", len(before), len(after))
	}
	kept := []string{"", "true", "null", "0", "{", "}", "[", "]"}
	for i, was := range before {
		stays := strings.HasPrefix(was, "key ") || slices.Contains(kept, was)
		if stays != (after[i] == was) {
			t.Errorf("token %d: %q became %q", i, was, after[i])
		}
	}
}

// leaves lists the strings and numbers of a document in order.
func leaves(t *testing.T, doc string) []string {
	t.Helper()
	var out []string
	for _, tok := range tokens(t, doc, true) {
		if !strings.HasPrefix(tok, "key ") && !slices.Contains([]string{"{", "}", "[", "]"}, tok) {
			out = append(out, tok)
		}
	}
	return out
}

func TestFakeSameValueSameFake(t *testing.T) {
	t.Parallel()
	got := leaves(t, mustFake(t, `["Zorptown","Quuxville","Zorptown",8123.5,-8123.5,8123.50,"8123.5",4711,4712,4711]`, 1))
	same := []int{0, 1, 0, 3, 4, 3, 3, 7, 8, 7} // the first leaf that holds the same value
	for i, first := range same {
		for k := range i {
			if equal := same[k] == first; equal != (got[i] == got[k]) {
				t.Errorf("leaves %d and %d: fakes %q and %q, want equal = %v", k, i, got[k], got[i], equal)
			}
		}
	}
}

func TestFakeDependsOnlyOnSeedAndShape(t *testing.T) {
	// covers: A1
	t.Parallel()
	one := `{"name":"Zorptown","amount":88123.45,"qty":-3,"tags":["Zorptown","blue",88123.45],"when":"2031-07-19T08:30:00+08:00","gone":null}`
	two := `{"name":"Quuxville Holdings","amount":0.5,"qty":900000,"tags":["Quuxville Holdings","a",0.5],"when":"2029-11-02T23:59:59-05:30","gone":null}`
	first := mustFake(t, one, 7)
	if second := mustFake(t, two, 7); second != first {
		t.Errorf("same seed and shape, different results:\n%s\n%s", first, second)
	}
	if again := mustFake(t, one, 7); again != first {
		t.Errorf("a second run differs:\n%s\n%s", first, again)
	}
	seen := map[string]int64{first: 7}
	for _, seed := range []int64{-1, 0, 1, 2, 8, 1 << 40} {
		out := mustFake(t, one, seed)
		if other, ok := seen[out]; ok {
			t.Errorf("seeds %d and %d give the same result:\n%s", other, seed, out)
		}
		seen[out] = seed
	}
}

// replaceLeaf is doc with value in place of the leaf at path, written as
// "$.name[0].name".
func replaceLeaf(t *testing.T, doc, path, value string) (string, bool) {
	t.Helper()
	dec := jsontext.NewDecoder(strings.NewReader(doc), jsontext.AllowDuplicateNames(true))
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			return "", false
		}
		if err != nil {
			t.Fatal(err)
		}
		kind := tok.Kind()
		at := dec.StackPointer()
		if kind == '{' || kind == '[' || kind == '}' || kind == ']' || dottedPath(string(at)) != path {
			continue
		}
		if k, n := dec.StackIndex(dec.StackDepth()); k == '{' && n%2 == 1 {
			continue // the key itself
		}
		end := int(dec.InputOffset())
		start := strings.LastIndex(doc[:end], ": ")
		if line := strings.LastIndex(doc[:end], "\n"); start < line {
			start = line + 1 // an element of an array
		} else {
			start += 2
		}
		indent := len(doc[start:end]) - len(strings.TrimLeft(doc[start:end], " "))
		return doc[:start+indent] + value + doc[end:], true
	}
}

var indexRE = regexp.MustCompile(`/(\d+)`)

// dottedPath turns a JSON pointer into the writing of Check.
func dottedPath(pointer string) string {
	return "$" + strings.ReplaceAll(indexRE.ReplaceAllString(pointer, "[$1]"), "/", ".")
}
