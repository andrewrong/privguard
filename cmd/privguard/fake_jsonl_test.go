package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// covers: A1
func TestFakeJSONL(t *testing.T) {
	t.Parallel()
	doc := `{"status":"open", "who":"Zorptown", "account_id":731, "rows":[1, 2]}` + "\n" +
		"\n" +
		`{"status":"shut","who":"Quuxville","account_id":732,"rows":[]}` + "\r\n" +
		"  \n" +
		`[{"who":"Zorptown","account_id":731}]` + "\n" +
		`"Quuxville"` + "\n"
	dir := t.TempDir()
	write(t, dir, "in.jsonl", doc)
	got := runFake(t, doc, "--jsonl", "--keep", "status")
	got.want(t, "stdin", 0)
	if named := invoke(t, dir, "", nil, "fake", "--seed", "1", "--keep", "status", "in.jsonl"); named != got {
		t.Errorf("a .jsonl file: %+v, want %+v", named, got)
	}
	lines := strings.Split(got.out, "\n")
	if len(lines) != 7 || lines[1] != "" || lines[3] != "  " || lines[6] != "" {
		t.Fatalf("the lines are not where they were: %q", lines)
	}
	type row struct {
		Status string `json:"status"`
		Who    string `json:"who"`
		ID     int    `json:"account_id"`
	}
	var first, second row
	var third []row
	var fourth string
	for i, into := range map[int]any{0: &first, 2: &second, 4: &third, 5: &fourth} {
		if err := json.Unmarshal([]byte(lines[i]), into); err != nil {
			t.Fatalf("line %d is not JSON: %v: %q", i+1, err, lines[i])
		}
		if strings.Contains(lines[i], " ") {
			t.Errorf("line %d is not compact: %q", i+1, lines[i])
		}
	}
	if !strings.HasPrefix(lines[0], `{"status":"open","who":"FAKE-TEXT-`) || !strings.HasSuffix(lines[2], "\r") {
		t.Errorf("key order, kept field or line ending lost: %q", lines)
	}
	if len(third) != 1 || third[0].Who != first.Who || third[0].ID != first.ID || fourth != second.Who {
		t.Errorf("equal values have unequal fakes:\n%s", got.out)
	}
	if first.Who == second.Who || first.ID == second.ID || first.ID != 990000001 || second.ID != 990000002 {
		t.Errorf("different values are not told apart:\n%s", got.out)
	}
}

// covers: A2
func TestFakeJSONLSelfCheckAcrossLines(t *testing.T) {
	t.Parallel()
	doc := `{"who":"Zorptown","n":81234.5}` + "\n\n" +
		`{"note":"visit Zorptown"}` + "\n" +
		`{"rows":[{"note":"paid 81,234.5 net"}]}` + "\n"
	got := runFake(t, doc, "--jsonl", "--keep", "note")
	got.want(t, "leak", 1,
		"line 3: $.note still holds the value of line 1: $.who",
		"line 4: $.rows[0].note still holds the value of line 1: $.n")
	if got.out != "" || strings.Contains(got.err, "Zorptown") || strings.Contains(got.err, "81234") {
		t.Errorf("output %q, error %q", got.out, got.err)
	}
	key := runFake(t, `{"a":1}`+"\n"+`{"order 81234567":2}`+"\n", "--jsonl")
	key.want(t, "data-like key", 1, "line 2: $.<key 1>")
	if key.out != "" || strings.Contains(key.err, "81234567") {
		t.Errorf("output %q, error %q", key.out, key.err)
	}
}

// covers: A3
func TestFakeJSONLBadLine(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"cut short":   `{"who":"Zorptown`,
		"two values":  `{"who":"Zorptown"} {"who":1}`,
		"bare word":   `Zorptown`,
		"bad UTF-8":   "\"Zorptown\xff\"",
		"over a line": `{"who":`,
	} {
		got := runFake(t, `{"a":1}`+"\n\n"+line+"\n"+`{"a":2}`+"\n", "--jsonl")
		got.want(t, name, 2, "line 3 is not one valid JSON value (at byte ")
		if got.out != "" || strings.Contains(got.err, "Zorp") {
			t.Errorf("%s: output %q, error %q", name, got.out, got.err)
		}
	}
}

// covers: A4
func TestFakeJSONLManifest(t *testing.T) {
	t.Parallel()
	doc := `{"status":"open","who":"Zorptown"}` + "\n" + `{"status":"shut","who":"Quuxville"}` + "\n"
	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	args := []string{"--jsonl", "--keep", "status"}
	plain := runFake(t, doc, args...)
	fakeOut(t, repo, doc, "a.fake.jsonl", args...).want(t, "out", 0)
	if data := read(t, repo, "a.fake.jsonl"); data != plain.out {
		t.Errorf("the data file is not what stdout gets:\n%s\n%s", data, plain.out)
	}
	sum := sha256.Sum256([]byte(plain.out))
	if got := manifestOf(t, repo, "a.fake.json")["sha256"]; got != hex.EncodeToString(sum[:]) {
		t.Errorf("sha256 %v in a.fake.meta.json", got)
	}
	check := func(name string) result { return invoke(t, repo, "", nil, "fake", "--check", name) }
	if got := check("a.fake.jsonl"); got != (result{}) {
		t.Errorf("matching pair: %+v", got)
	}

	// The output must be named after what it holds.
	for name, more := range map[string][]string{"b.fake.json": args, "b.fake.jsonl": nil} {
		fakeOut(t, repo, `{"status":"open"}`, name, more...).want(t, name, 2, "--out")
	}
	// Two data files cannot share one manifest.
	before := snapshot(t, repo)
	fakeOut(t, repo, `{"who":"Plover"}`, "a.fake.json").want(t, "beside a .jsonl", 2, "a.fake.jsonl", "manifest")
	if after := snapshot(t, repo); !reflect.DeepEqual(after, before) {
		t.Errorf("the files changed: %v, want %v", after, before)
	}
	push := func() {
		git(t, repo, "add", "-A")
		git(t, repo, "commit", "-q", "-m", "work")
	}
	push()
	checkPush(t, repo, home).want(t, "matching", 0)

	write(t, repo, "a.fake.jsonl", plain.out+"\n")
	check("a.fake.jsonl").want(t, "changed", 1, "a.fake.jsonl: changed")
	push()
	scan := func() result { return invoke(t, repo, "", nil, "scan", "--home", home, repo) }
	for name, got := range map[string]result{"push": checkPush(t, repo, home), "scan": scan()} {
		got.want(t, name, 0, "a.fake.jsonl: changed")
	}

	write(t, repo, "a.fake.jsonl", plain.out)
	write(t, repo, "a.fake.json", "{}\n")
	check("a.fake.jsonl").want(t, "shared", 1, "a.fake.jsonl: ", "share")
	check("a.fake.json").want(t, "shared", 1, "a.fake.json: ", "share")
	push()
	for name, got := range map[string]result{"push": checkPush(t, repo, home), "scan": scan()} {
		got.want(t, name, 0, "a.fake.json: ", "a.fake.jsonl: ", "share")
	}

	// The manifest alone being pushed reminds of the .jsonl file too.
	git(t, repo, "rm", "-q", "a.fake.json")
	push()
	git(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")
	write(t, repo, "a.fake.meta.json", "{}\n")
	push()
	checkPush(t, repo, home).want(t, "manifest", 0, "a.fake.jsonl: the manifest cannot be read")
}

// Compact lines put many fields on one line; the rules must still take them.
func TestFakeJSONLOutputPassesCheckPush(t *testing.T) {
	t.Parallel()
	made := "zq" + "-made-up-7"
	line, err := json.Marshal(map[string]any{
		"account_id": 731, "amount": 88123.45, "shares": 918273, "balance": "8,123.75",
		"email": email, "host": "10." + "1.2.3", "phone": "139" + "00000000",
		"name": word, "password": made, "note": "write to " + email, "day": "2031-07-19",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := runFake(t, string(line)+"\n"+string(line)+"\n", "--jsonl")
	out.want(t, "fake", 0)
	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	commit(t, repo, "testdata/sample.fake.jsonl", out.out)
	got := checkPush(t, repo, home)
	got.want(t, "check-push", 0)
	if strings.Contains(got.err, "significant digits") {
		t.Errorf("check-push reminds of the fake lines:\n%s\n%s", got.err, out.out)
	}
}
