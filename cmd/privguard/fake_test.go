package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// runFake runs the command on a document on standard input.
func runFake(t *testing.T, doc string, args ...string) result {
	t.Helper()
	return invoke(t, t.TempDir(), doc, nil, append([]string{"fake", "--seed", "1", "-"}, args...)...)
}

func TestFakeOutputPassesCheckText(t *testing.T) {
	// covers: A8
	t.Parallel()
	home := newHome(t, "version = 1\n", word+"\n")
	phone, made := "139"+"00000000", "zq"+"-made-up-7"
	link := strings.Join([]string{"https:", "//bob:", made, "@", "zqmail.zz/a"}, "")
	doc, err := json.Marshal(map[string]any{
		"email": email, "host": "10." + "1.2.3", "peer": "10." + "1.2.3" + ":8080", "phone": phone,
		"mobile": "+86 139" + "-0000-0000", "site": link, "note": "write to " + email, "owner": word,
		"home": "/ho" + "me/zq/file", "ids": []any{phone, json.Number(phone)}, "chat": "-100" + "7777777777",
		"password": made, "db_pwd": email, "passwordRef": made, "password_" + "changed": "2031-07-19",
	})
	if err != nil {
		t.Fatal(err)
	}
	invoke(t, t.TempDir(), string(doc), nil, "check-text", "--home", home).want(t, "the real document", 1)
	out := runFake(t, string(doc))
	out.want(t, "fake", 0)
	if !json.Valid([]byte(out.out)) {
		t.Fatalf("the output is not JSON:\n%s", out.out)
	}
	if got := invoke(t, t.TempDir(), out.out, nil, "check-text", "--home", home); got.code != 0 {
		t.Errorf("check-text refuses the fake document:\n%s%s\n%s", got.out, got.err, out.out)
	}
}

func TestFakeKeepField(t *testing.T) {
	// covers: A5
	t.Parallel()
	doc := `{"kind":{"code":"zq\u002d7","n":1.50,"deep":[{"at":"2031-07-19"},null]},"rows":[{"kind":"Quuxville","who":"Zorptown"}],"Kind":"Plover"}`
	got := runFake(t, doc, "--keep", "kind", "--keep=n")
	got.want(t, "keep", 0, `"code": "zq\u002d7"`, `"n": 1.50`, `"at": "2031-07-19"`, `"kind": "Quuxville"`, `"who": "FAKE-TEXT-`, `"Kind": "FAKE-TEXT-`)
	if strings.Contains(got.out, "Zorptown") || strings.Contains(got.out, "Plover") {
		t.Errorf("a field that is not kept is still there:\n%s", got.out)
	}
}

func TestFakeKeepUnknownField(t *testing.T) {
	// covers: A5
	t.Parallel()
	doc := `{"kind":"kindred","list":[{"n":1}]}`
	for _, name := range []string{"Kind", "kindred", "0", "", word} {
		got := runFake(t, doc, "--keep", "n", "--keep", name)
		got.want(t, "unknown field "+name, 2, "--keep", "number 2")
		if got.out != "" || strings.Contains(got.err, "kindred") {
			t.Errorf("unknown field %q: output %q, error %q", name, got.out, got.err)
		}
	}
}

func TestFakeSelfCheckCatchesLeak(t *testing.T) {
	// covers: A6
	t.Parallel()
	phone := "139" + "00000000"
	for _, c := range []struct{ name, doc, value string }{
		{"text in text", `{"who":{"name":"Zorptown"},"note":["visit Zorptown soon"]}`, "Zorptown"},
		{"six characters", `{"who":{"name":"Zorpto"},"note":["visitZorptown"]}`, "Zorpto"},
		{"six characters of another script", `{"who":{"name":"左拉普镇公司"},"note":["致左拉普镇公司的信"]}`, "左拉普镇公司"},
		{"digits as text", `{"who":{"name":"000651"},"note":["bought 000651"]}`, "000651"},
		{"number in text", `{"who":{"name":81234.50},"note":["paid 81,234.5 net"]}`, "81,234.5"},
		{"number in groups", `{"who":{"name":6222000012},"note":["on 5 6222 0000 12."]}`, "6222 0000 12"},
		{"text number as number", `{"who":{"name":"81,234.50"},"note":[1,{"x":["81234.5 net"]}]}`, "81234.5"},
		{"negative number", `{"who":{"name":-4711},"note":["minus 4711"]}`, "4711"},
		{"exponent", `{"who":{"name":4.711e3},"note":["4711!"]}`, "4711"},
		{"phone", `{"who":{"name":"` + phone + `"},"note":["call ` + phone + `"]}`, phone},
		{"escaped", `{"who":{"name":"Zorp\u0074own"},"note":["at Z\u006frptown"]}`, "Zorptown"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := runFake(t, c.doc, "--keep", "note")
			got.want(t, "leak", 1, "$.who.name", "$.note[")
			if got.out != "" {
				t.Errorf("a refused run wrote output:\n%s", got.out)
			}
			if strings.Contains(got.err, c.value) {
				t.Errorf("the message repeats the value:\n%s", got.err)
			}
		})
	}
	t.Run("the path does not repeat it either", func(t *testing.T) {
		got := runFake(t, `{"who":"Zorptown","at Zorptown":{"note":"visit Zorptown"}}`, "--keep", "note")
		got.want(t, "leak", 1, "$.who", "<key 2>.note")
		if strings.Contains(got.err, "Zorptown") {
			t.Errorf("the path repeats the value:\n%s", got.err)
		}
	})
}

// TestFakeSelfCheckAccepts holds what looks like a leak and is none.
func TestFakeSelfCheckAccepts(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"short text":             `{"a":"Zorpt","note":"visit Zorptown"}`,
		"short number":           `{"a":471,"b":47100,"c":0.0471,"note":"471 of 47100 and 0.0471"}`,
		"another number":         `{"a":4711,"note":"14711 and 47110 and 47.11"}`,
		"true and null":          `{"a":true,"b":null,"c":"","note":"true null"}`,
		"equal to a kept value":  `{"a":"Zorptown","b":81234.5,"list":[{"note":"Zorptown"},{"note":"81,234.50"},{"note":"at Zorptown"}]}`,
		"the fixed fake values":  `{"a":"2000-01-01","b":"00:00","c":"example.com","d":"https://example.com/","e":"` + "138" + "00000000" + `","note":"x"}`,
		"same as the fakes made": `{"a":"example","b":"user@example.com","at":"2031-07-19T00:00:00Z","t":"00:00:00","note":"x"}`,
	} {
		runFake(t, doc, "--keep", "note").want(t, name, 0, `"note"`)
	}
}

func TestFakeRefusesDataLikeKey(t *testing.T) {
	// covers: A7
	t.Parallel()
	for name, key := range map[string]string{
		"digits":     "order 81234567",
		"four":       "y2031",
		"email":      email,
		"address":    "10." + "1.2.3",
		"home path":  "/ho" + "me/zq/file",
		"other nums": "８１２３",
	} {
		t.Run(name, func(t *testing.T) {
			doc := `{"rows":[{"first":1,"` + key + `":{"x":1}}]}`
			got := runFake(t, doc)
			got.want(t, "data-like key", 1, "$.rows[0].<key 2>")
			if got.out != "" || strings.Contains(got.err, key) {
				t.Errorf("output %q, error %q", got.out, got.err)
			}
			if kept := runFake(t, doc, "--keep", key); kept.code != 0 || !strings.Contains(kept.out, `"x": 1`) {
				t.Errorf("--keep of the key: exit %d\n%s%s", kept.code, kept.out, kept.err)
			}
			if kept := runFake(t, doc, "--keep", "rows"); kept.code != 0 {
				t.Errorf("--keep of a field around it: exit %d\n%s", kept.code, kept.err)
			}
		})
	}
	t.Run("ordinary keys", func(t *testing.T) {
		runFake(t, `{"$schema":"a","@type":"b","a.b":"c","first name":"d","line_123":"e","":"f","名称":"g","k":{"--x":1}}`).
			want(t, "ordinary keys", 0)
	})
}

func TestFakeArguments(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "in.json", `{"a":"Zorptown","b":"Quuxville"}`)
	first := invoke(t, dir, "", nil, "fake", "--seed", "5", "--keep", "a", "in.json")
	first.want(t, "flags first", 0, `"a": "Zorptown"`, `"b": "FAKE-TEXT-`)
	for _, args := range [][]string{
		{"in.json", "--seed", "5", "--keep", "a"},
		{"--keep=a", "in.json", "--seed=5"},
		{"--seed", "5", "--keep", "a", filepath.Join(dir, "in.json")},
	} {
		if got := invoke(t, dir, "", nil, append([]string{"fake"}, args...)...); got != first {
			t.Errorf("%q: %+v, want %+v", args, got, first)
		}
	}
	for _, args := range [][]string{
		{}, {"in.json"}, {"--seed", "5"}, {"--seed", "x", "in.json"}, {"--seed", "5", "in.json", "in.json"},
		{"--seed", "5", "--home", dir, "in.json"}, {"--seed", "5", "in.json", "--keep"},
	} {
		got := invoke(t, dir, "", nil, append([]string{"fake"}, args...)...)
		got.want(t, strings.Join(args, " "), 2, "usage", "fake --seed N")
		if got.out != "" {
			t.Errorf("%q wrote output: %s", args, got.out)
		}
	}
}

func TestFakeInputErrors(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"empty":            "",
		"cut short":        `{"a":"Zorptown`,
		"trailing value":   `{"a":"Zorptown"} "Zorptown"`,
		"trailing garbage": `{"a":1}Zorptown`,
		"bad value":        `{"a":Zorptown}`,
		"bad escape":       `{"Zorptown\q":1}`,
		"bad UTF-8":        "{\"Zorptown\":\"\xff\"}",
		"no comma":         `{"Zorptown":1 "b":2}`,
	} {
		got := runFake(t, doc)
		got.want(t, name, 2, "at byte ")
		if got.out != "" || strings.Contains(got.err, "Zorp") {
			t.Errorf("%s: output %q, error %q", name, got.out, got.err)
		}
	}
	big := runFake(t, `"`+strings.Repeat("x", maxText)+`"`)
	big.want(t, "too large", 2, "over 16777216 bytes")
	dir := t.TempDir()
	for _, file := range []string{"none.json", "."} {
		got := invoke(t, dir, "", nil, "fake", "--seed", "1", file)
		got.want(t, file, 2)
		if got.out != "" || strings.Contains(got.err, dir) {
			t.Errorf("%s: output %q, error %q", file, got.out, got.err)
		}
	}
}
