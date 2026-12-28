package fake_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

// sampleRecord holds a value of every kind of field. Each is invented; those a
// rule would refuse are assembled.
func sampleRecord() string {
	mail := j("qa", "@", "zqmail", ".", "zz")
	mobile := j("139", strings.Repeat("0", 8))
	return `{"status":"open","accountId":81234567,"ids":[81234567,81234568],"order_no":"ZQ-77","number":"81234567",` +
		`"who":"Quillfeather","password":"zq hunter","pwd":["81234.5","` + mail + `"],"mail":"` + mail + `",` +
		`"site":"https://zqsite.zz/a","ip":"192.0.2.77","ip6":"2001:db8::77","tel":"` + mobile + `",` +
		`"when":"2031-07-19T08:30:00+08:00","at":"11:45 PM","day":"20310719","long":"Jan 2, 2031","count":12,"big":81234567,` +
		`"price":81234.5,"small":-0.000123456,"text_number":"77,665.10","zero":0,"cents":0.00,"nil_text":"0",` +
		`"none":null,"yes":true,"empty":"","deep":[[{"x":"y"}]]}`
}

// fakeAndCheck fakes input, then fakes the result again, and checks both.
func fakeAndCheck(t *testing.T, input string, opt fake.Options) {
	t.Helper()
	first, err := fake.JSON([]byte(input), opt)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if err := fake.Check(first, opt); err != nil {
		t.Fatalf("seed %d: %v of:\n%.2000s", opt.Seed, err, first)
	}
	opt.Seed++
	second, err := fake.JSON(first, opt)
	if err != nil {
		t.Fatalf("JSON of the fake: %v", err)
	}
	if err := fake.Check(second, opt); err != nil {
		t.Fatalf("seed %d, faked twice: %v of:\n%.2000s", opt.Seed, err, second)
	}
}

// addresses is a JSON array of count IPv4 addresses, all different.
func addresses(count int) string {
	var out []string
	for i := range count {
		out = append(out, `"`+j("10.", strconv.Itoa(i/62500), ".", strconv.Itoa(i/250%250), ".", strconv.Itoa(i%250))+`"`)
	}
	return "[" + strings.Join(out, ",") + "]"
}

func TestCheckAcceptsOwnOutput(t *testing.T) {
	// covers: A1
	t.Parallel()
	for name, c := range map[string]struct {
		input string
		keep  []string
		seeds int64
	}{
		"every kind":  {input: sampleRecord(), seeds: 40},
		"kept fields": {input: sampleRecord(), keep: []string{"status", "who", "yes", "none"}, seeds: 10},
		"a leaf":      {input: `"Quillfeather"`, seeds: 10},
		// More values of one kind than there are documentation addresses.
		"many": {input: addresses(1000), seeds: 3},
		// And more than the four hex digits of the last group hold.
		"very many": {input: addresses(67_000), seeds: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range c.seeds {
				fakeAndCheck(t, c.input, fake.Options{Seed: seed, Keep: c.keep})
			}
		})
	}
}

func TestCheckJSONL(t *testing.T) {
	// covers: A1
	t.Parallel()
	input := sampleRecord() + "\n\n" + sampleRecord() + "\r\n"
	for seed := range int64(20) {
		fakeAndCheck(t, input, fake.Options{Seed: seed, Keep: []string{"status"}, JSONL: true})
	}
	if err := fake.Check([]byte(input), fake.Options{JSONL: false}); err == nil || slices.Contains(strings.Fields(err.Error()), "Quillfeather") {
		t.Errorf("lines read as one document: %v", err)
	}
}

// refused checks data and returns the problems of the refusal.
func refused(t *testing.T, data string, opt fake.Options) []string {
	t.Helper()
	err := fake.Check([]byte(data), opt)
	var r *fake.Refusal
	if !errors.As(err, &r) {
		t.Errorf("Check of %s: %v, want a refusal", data, err)
		return nil
	}
	return r.Problems
}

func TestCheckRefusesOneRealLeaf(t *testing.T) {
	// covers: A2
	t.Parallel()
	out, err := fake.JSON([]byte(sampleRecord()), fake.Options{Seed: 5})
	if err != nil {
		t.Fatal(err)
	}
	// An invented value that reads as a real one, for every leaf that is
	// neither null nor a boolean.
	mail := `"` + j("li", "@", "zqfirm", ".", "zz") + `"`
	real := map[string]string{
		"$.status": `"closed"`, "$.accountId": `55012873`, "$.ids[0]": `55012874`, "$.ids[1]": `55012875`,
		"$.order_no": `"QX-2291"`, "$.number": `"55012873"`, "$.who": `"Brambleton"`,
		"$.password": `"qx river"`, "$.pwd[0]": `"55012.8"`, "$.pwd[1]": `"qx meadow"`, "$.mail": mail,
		"$.site": `"` + j("https:", "//zqfirm.zz/b") + `"`, "$.ip": `"` + j("10.", "20.30.40") + `"`,
		"$.ip6": `"` + j("fd00:", ":5") + `"`, "$.tel": `"` + j("137", "00000000") + `"`,
		"$.when": `"1987-06-05T14:20:00+09:00"`, "$.at": `"3:15 PM"`, "$.day": `"19870605"`, "$.long": `"Jun 5, 1987"`,
		"$.count": `4821`, "$.big": `55012873`, "$.price": `6093.75`, "$.small": `0.00048213`, "$.text_number": `"6,093.75"`,
		"$.zero": `4821`, "$.cents": `48.21`, "$.nil_text": `"4821"`, "$.empty": `"Brambleton"`, "$.deep[0][0].x": `"Brambleton"`,
	}
	leaf := 0
	for path, value := range real {
		forged, found := replaceLeaf(t, string(out), path, value)
		if !found {
			t.Fatalf("no leaf %s in:\n%s", path, out)
		}
		leaf++
		if got := refused(t, forged, fake.Options{}); !slices.Equal(got, []string{path}) {
			t.Errorf("%s replaced: problems %q", path, got)
		}
	}
	var all int
	for _, v := range leaves(t, string(out)) {
		if v != "null" && v != "true" {
			all++
		}
	}
	if leaf != all {
		t.Errorf("%d of %d leaves tried", leaf, all)
	}
	line := `{"n":500,"who":"FAKE-TEXT-123456"}`
	rows := line + "\n\n" + `{"n":500,"who":"Brambleton"}` + "\n"
	if got := refused(t, rows, fake.Options{JSONL: true}); !slices.Equal(got, []string{"line 3: $.who"}) {
		t.Errorf("JSONL: problems %q", got)
	}
}
