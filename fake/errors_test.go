package fake_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

func TestCheckErrorsHoldNoValues(t *testing.T) {
	// covers: A5
	t.Parallel()
	mail := j("li", "@", "zqfirm", ".", "zz")
	opt := fake.Options{Scanner: scanner(t, "brambleton")}
	for name, c := range map[string]struct {
		data  string
		jsonl bool
		want  []string // problems; nil: any error
	}{
		"value as a key": {data: `{"Quillfeather":{"x":500},"who":"Quillfeather"}`, want: []string{"$.who"}},
		"refused value in a key": {data: `{"of Quillfeather":{"x":"zz top"},"who":"Quillfeather"}`,
			want: []string{"$.<key 1>.x", "$.who"}},
		"refused number in a key": {data: `{"n48.21":{"x":"zz top"},"total":48.21}`,
			want: []string{"$.<key 1>.x", "$.total"}},
		"address as a key":   {data: `{"` + mail + `":"Quillfeather"}`, want: []string{"$.<key 1>"}},
		"word of the caller": {data: `{"Brambleton":{"a":"Quillfeather"}}`, want: []string{"$.<key 1>", "$.<key 1>.a"}},
		"not JSON":           {data: `{"who":"Quillfeather",}`},
		"not a line":         {data: `{"who":"Quillfeather"` + "\n", jsonl: true},
		"after the value":    {data: `{} "Quillfeather"`},
		"not text":           {data: "\"Quillfeather\xff\""},
	} {
		t.Run(name, func(t *testing.T) {
			opt := opt
			opt.JSONL = c.jsonl
			err := fake.Check([]byte(c.data), opt)
			if err == nil {
				t.Fatal("no error")
			}
			for _, value := range []string{"Quillfeather", "Brambleton", "48.21", "zqfirm", "zz top"} {
				if strings.Contains(err.Error(), value) {
					t.Errorf("the error holds %q: %v", value, err)
				}
			}
			if c.want != nil {
				if got := refused(t, c.data, opt); !slices.Equal(got, c.want) {
					t.Errorf("problems %q, want %q", got, c.want)
				}
			}
		})
	}
	t.Run("a kept name", func(t *testing.T) {
		err := fake.Check([]byte(`{}`), fake.Options{Keep: []string{"Quillfeather"}})
		if err == nil || strings.Contains(err.Error(), "Quillfeather") {
			t.Errorf("error %v", err)
		}
	})
	t.Run("many", func(t *testing.T) {
		got := refused(t, "["+strings.Repeat(`"Quillfeather",`, 29)+`"Quillfeather"]`, fake.Options{})
		if len(got) != 21 || got[0] != "$[0]" || got[19] != "$[19]" || got[20] != "and 10 more" {
			t.Errorf("problems %q", got)
		}
	})
}

func TestCheckErrorsHoldNoValuesHoweverShort(t *testing.T) {
	// covers: A5
	t.Parallel()
	for name, c := range map[string]struct {
		data string
		keep []string
		want []string
	}{
		"name of two characters as a key":   {data: `{"张三":{"name":"张三"}}`, want: []string{"$.<key 1>.name"}},
		"name of two characters in a key":   {data: `{"for 张三":{"name":"张三"}}`, want: []string{"$.<key 1>.name"}},
		"name of three characters as a key": {data: `{"Zoe":{"who":"Zoe"}}`, want: []string{"$.<key 1>.who"}},
		"name of three characters in a key": {data: `{"row_Zoe":{"who":"Zoe"}}`, want: []string{"$.<key 1>.who"}},
		"one letter":                        {data: `{"Q":{"who":"Q"}}`, want: []string{"$.<key 1>.who"}},
		"ID of three digits as a key":       {data: `{"471":{"id":471}}`, want: []string{"$.<key 1>.id"}},
		"ID of three digits in a key":       {data: `{"acct 471":{"id":471}}`, want: []string{"$.<key 1>.id"}},
		"ID of three digits as a string":    {data: `{"acct 471":{"id":"471"}}`, want: []string{"$.<key 1>.id"}},
		"ID with a sign":                    {data: `{"acct471":{"id":-471}}`, want: []string{"$.<key 1>.id"}},
		"ID written another way":            {data: `{"acct 471":{"id":471.0}}`, want: []string{"$.<key 1>.id"}},
		"ID inside longer digits":           {data: `{"acct471":{"id":-47}}`, want: []string{"$.<key 1>.id"}},
		"ID zero":                           {data: `{"acct 0":{"id":0}}`, want: []string{"$.<key 1>.id"}},
		"value of another field":            {data: `{"Zoe":{"x":"zz top"},"who":"Zoe"}`, want: []string{"$.<key 1>.x", "$.who"}},
		"kept value": {data: `{"n7":{"state":"7"}}`, keep: []string{"state"},
			want: []string{"$.<key 1>.state"}},
		// The empty string is in every key and hides none.
		"empty kept value": {data: `{"row":{"state":""}}`, keep: []string{"state"}, want: []string{"$.row.state"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := refused(t, c.data, fake.Options{Keep: c.keep}); !slices.Equal(got, c.want) {
				t.Errorf("problems %q, want %q", got, c.want)
			}
		})
	}
}
