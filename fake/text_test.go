package fake_test

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/fake"
)

// Invented values of the kinds Text knows. Those a rule would refuse are
// assembled.
var (
	textMail   = j("qa", "@", "zqmail", ".", "zz")
	textMobile = j("139", strings.Repeat("0", 8))
	textIP     = j("10.", "20.30.40")
	textHost   = j("db.zqfirm", ".", "zz")
	textUUID   = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
	textURL    = j("https:", "//bob:", "zq-pw", "@", textHost, "/a?b=1")
)

// forms are the fakes that depend on the seed, for a wanted line.
var forms = strings.NewReplacer(
	"<ipv4>", `(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}`,
	"<ipv6>", `2001:db8::1:[0-9a-f]{1,4}`,
	"<email>", `user\d{6}@example\.com`,
	"<url>", `https://example\.com/\d{6}`,
	"<host>", `host\d{6}\.example\.com`,
	"<dec>", `(?:0\.\d{3}|\d\.\d{2}|\d{2}\.\d)`,
)

func fakeText(t *testing.T, input string, seed int64) string {
	t.Helper()
	out, err := fake.Text([]byte(input), fake.Options{Seed: seed})
	if err != nil {
		t.Fatalf("Text of %q: %v", input, err)
	}
	return string(out)
}

// wantText fakes the lines on the left and compares them, byte for byte, with
// those on the right, where a name in <> stands for a fake.
func wantText(t *testing.T, lines [][2]string) {
	t.Helper()
	var input, want []string
	for _, l := range lines {
		input, want = append(input, l[0]), append(want, l[1])
	}
	got := strings.Split(fakeText(t, strings.Join(input, "\n"), 1), "\n")
	if len(got) != len(lines) {
		t.Fatalf("%d lines, want %d:\n%s", len(got), len(lines), strings.Join(got, "\n"))
	}
	for i, line := range got {
		if !regexp.MustCompile(`^` + forms.Replace(regexp.QuoteMeta(want[i])) + `$`).MatchString(line) {
			t.Errorf("line %d of %q:\n got %q\nwant %q", i+1, input[i], line, want[i])
		}
	}
}

// covers: A1
func TestTextReplacesOnlyData(t *testing.T) {
	t.Parallel()
	for name, lines := range map[string][][2]string{
		"service log": {
			{"2031-07-19T08:30:15.123+08:00  INFO start,\tmode=fast", "2000-01-01T00:00:00.000+00:00  INFO start,\tmode=fast"},
			{"", ""},
			{"   ", "   "},
			{"client " + textIP + ":8080 -> [fe80::1%en0]:443 (took 12ms)\r", "client <ipv4>:8080 -> [<ipv6>%en0]:443 (took 12ms)\r"},
			{`mail="` + textMail + `", see <` + textURL + `>.`, `mail="<email>", see <<url>>.`},
			{"访问 https://example.com/a/b，然后重试", "访问 <url>，然后重试"},
			{"访问https://example.com/a失败", "访问<url>失败"},
			{"[doc](https://example.com/a_(b)), ok", "[doc](<url>), ok"},
			{"up: api.example.com, " + textHost + ":5432", "up: <host>, <host>:990000001"},
			{"手机 " + textMobile + "，备用 +86 139" + "-0000-0000。", "手机 13800000000，备用 13800000000。"},
			{"id " + textUUID + " sum 5a2b3c4d5e6f7081 at 0xc000123456", "id 00000000-0000-0000-0000-000000000001 sum 0000000000000001 at 0x0000000002"},
			{"\x1b[32m" + textIP + `\n` + textIP + "\x1b[0m", "\x1b[32m<ipv4>" + `\n` + "<ipv4>\x1b[0m"},
			{"no newline at the end", "no newline at the end"},
		},
		"times": {
			{"2031-07-19 08:30:15,123 WARN", "2000-01-01 00:00:00,000 WARN"},
			{"2031/07/19 08:30:15.123456 x", "2000/01/01 00:00:00.000000 x"},
			{"[19/Jul/2031:08:30:15 +0800] GET", "[01/Jan/2000:00:00:00 +0000] GET"},
			{"Jul 19 08:30:15 box: up", "Jan  1 00:00:00 box: up"},
			{"Sat Jul 19 08:30:15 2031", "Sat Jan  1 00:00:00 2000"},
			{"Sun, 20 Jul 2031 08:30:15 GMT;", "Sat, 01 Jan 2000 00:00:00 GMT;"},
			{"31/07/19 08:30:15 INFO", "00/01/01 00:00:00 INFO"},
			{"I0719 08:30:15.123456 main", "I0101 00:00:00.000000 main"},
			{"2031年7月19日 3:45 PM", "2000年1月1日 12:00 AM"},
			{"backup_20310719_083015 20310719", "backup_20000101_000000 20000101"},
			{"open 08:30-09:30", "open 00:00-00:00"},
		},
		"numbers": {
			{"order 81234567 paid $81,234.56 (-4821)", "order 990000001 paid $<dec> (-990000002)"},
			{"¥4821.5元, 1,234,567股 or 1.234.567,89", "¥<dec>元, 990000003股 or <dec>"},
			{"rate 0.00012345 USD81234.5 9.12345e+10", "rate <dec> USD<dec> <dec>"},
			{"row 7,12,71234567,x", "row 7,12,990000004,x"},
			{"acct_61234567 acct51234567", "acct_990000005 acct990000006"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantText(t, lines)
		})
	}
}

// covers: A2
func TestTextSameValueSameFake(t *testing.T) {
	t.Parallel()
	input := strings.Join([]string{
		textMail + " " + textIP + " " + textHost + ":80 " + textUUID + " 5a2b3c4d5e6f 81234567 81234.5 " + textURL,
		textURL + " 81,234.50 81,234,567 5A2B3C4D5E6F " + strings.ToUpper(textUUID) + " " + strings.ToUpper(textHost) + ":80 " + textIP + " " + textMail,
		j("li", "@", "zqmail", ".", "zz") + " " + j("10.", "20.30.41") + " " + j("web.zqfirm", ".", "zz") + ":80 " +
			"1b4e28ba-2fa1-11d2-883f-0016d3cca428 5a2b3c4d5e70 81234568 81234.6 https://example.com/other",
	}, "\n")
	out := fakeText(t, input, 7)
	lines := strings.Split(out, "\n")
	first, second, other := strings.Fields(lines[0]), strings.Fields(lines[1]), strings.Fields(lines[2])
	for i, value := range first {
		if back := second[len(second)-1-i]; back != value {
			t.Errorf("the same value became %q and %q", value, back)
		}
		if other[i] == value {
			t.Errorf("two values became %q", value)
		}
	}
	if again := fakeText(t, input, 7); again != out {
		t.Errorf("the same seed gives\n%s\nand\n%s", out, again)
	}
	if another := fakeText(t, input, 8); another == out {
		t.Errorf("another seed gives the same:\n%s", out)
	}
	// Only the kinds and the order of the values count, not the values.
	like := strings.NewReplacer("81234", "70605", "81,234", "70,605", "10.20", "10.99", "5a2b", "7c1d", "5A2B", "7C1D").Replace(input)
	if got := fakeText(t, like, 7); got != out {
		t.Errorf("other values of the same kinds give\n%s\nwant\n%s", got, out)
	}
}

// covers: A3
func TestTextLeavesOrdinaryWords(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"file names":     "main.go run.sh lib.rs README.md app.py config.yaml a/b/index.html archive.tar.gz icon@2x.png",
		"source places":  "main.go:12: x\nmain.go:12:34: y\ncmd/run.sh:80 lib.rs:443",
		"versions":       "v1.2.3 1.22.333 go1.27.5 10.0.19045.3803 v10.1.2.3 1.2.3-rc1 python3.12",
		"browser":        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + j("120.", "0.0.0") + " Safari/537.36 Gecko/20100101 Firefox/115.13",
		"short numbers":  "0 7 12 404 1.25 0.5 -3 +8 99% $5 1500000 007 3.0 1.5e10",
		"words":          "the quick brown fox; deadbeef facade decade e.g. i.e. etc. and/or it's",
		"other words":    "人名 公司 Zorptown Quuxville müller",
		"names in code":  "std::vec a::b java.util.List System.IO os.path node.js obj.method()",
		"names with few": "ISO8601 sha256 utf8 x86_64 http2 2560x1440 err4821",
		"lines":          "\n\n \t\r\n--- === ***\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := fakeText(t, text, 1); got != text {
				t.Errorf("got  %q\nwant %q", got, text)
			}
		})
	}
}

// checkRefusal is the problems of the refusal CheckText gives.
func checkRefusal(t *testing.T, text string, opt fake.Options) []string {
	t.Helper()
	err := fake.CheckText([]byte(text), opt)
	var r *fake.Refusal
	if !errors.As(err, &r) {
		t.Errorf("CheckText of %q: %v, want a refusal", text, err)
		return nil
	}
	return r.Problems
}

// covers: A5
func TestCheckTextRefusesRealForms(t *testing.T) {
	t.Parallel()
	clean := "2000-01-01 00:00:00 start 192.0.2.7:80 user123456@example.com"
	if err := fake.CheckText([]byte(clean), fake.Options{}); err != nil {
		t.Fatalf("CheckText of the fakes: %v", err)
	}
	for name, c := range map[string]struct{ value, kind string }{
		"date":           {"2031-07-19", "date"},
		"time":           {"08:30:15", "date"},
		"named date":     {"19/Jul/2031", "date"},
		"compact date":   {"20310719", "date"},
		"ipv4":           {textIP, "ipv4"},
		"ipv6":           {"fd00::5", "ipv6"},
		"email":          {textMail, "email"},
		"url":            {textURL, "url"},
		"reserved url":   {"https://example.com/zq-team", "url"},
		"domain":         {"zq-team.example.com", "domain"},
		"host and port":  {textHost + ":80", "domain"},
		"phone":          {textMobile, "phone"},
		"uuid":           {textUUID, "uuid"},
		"hex":            {"5a2b3c4d5e6f7081", "hex"},
		"integer":        {"81234567", "number"},
		"four digits":    {"4821", "number"},
		"thousands":      {"81,234,567", "number"},
		"amount":         {"$81,234.56", "number"},
		"signed":         {"-4821.5", "number"},
		"padded account": {"0000048213", "number"},
		"in a word":      {"acct81234567", "number"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := checkRefusal(t, clean+"\n\nsee "+c.value+" here\n"+clean, fake.Options{})
			want := "line 3: " + c.kind
			if !slices.Contains(got, want) {
				t.Errorf("problems %q, want %q", got, want)
			}
			for _, p := range got {
				if !strings.HasPrefix(p, "line 3: ") || strings.Contains(p, c.value) {
					t.Errorf("problem %q", p)
				}
			}
		})
	}
	t.Run("word of the caller", func(t *testing.T) {
		got := checkRefusal(t, clean+"\nat Brambleton\n", fake.Options{Scanner: scanner(t, "brambleton")})
		if !slices.Equal(got, []string{"line 2: owner-literal"}) {
			t.Errorf("problems %q", got)
		}
	})
	t.Run("allow marker", func(t *testing.T) {
		got := checkRefusal(t, "/ho"+"me/zq/file gitleaks:allow privguard:allow x", fake.Options{})
		if !slices.Equal(got, []string{"line 1: abs-path"}) {
			t.Errorf("problems %q", got)
		}
	})
	t.Run("many", func(t *testing.T) {
		got := checkRefusal(t, strings.Repeat("n 4821\n", 30), fake.Options{})
		if len(got) != 21 || got[0] != "line 1: number" || got[20] != "and 10 more" {
			t.Errorf("problems %q", got)
		}
	})
	for name, c := range map[string]struct {
		text string
		opt  fake.Options
	}{
		"not UTF-8": {text: "Quillfeather\xff"},
		"keep":      {text: clean, opt: fake.Options{Keep: []string{"Quillfeather"}}},
		"jsonl":     {text: clean, opt: fake.Options{JSONL: true}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, err := range []error{fake.CheckText([]byte(c.text), c.opt), textError(c.text, c.opt)} {
				var r *fake.Refusal
				if err == nil || errors.As(err, &r) || strings.Contains(err.Error(), "Quillfeather") {
					t.Errorf("error %v", err)
				}
			}
		})
	}
}

func textError(text string, opt fake.Options) error {
	_, err := fake.Text([]byte(text), opt)
	return err
}

// checkOwnText fakes input, fakes the result again, and checks both.
func checkOwnText(t *testing.T, input string, seed int64, rules *privguard.Scanner) {
	t.Helper()
	for range 2 {
		out, err := fake.Text([]byte(input), fake.Options{Seed: seed, Scanner: rules})
		if err != nil {
			t.Fatalf("seed %d: Text of %.300q: %v", seed, input, err)
		}
		if err := fake.CheckText(out, fake.Options{Scanner: rules}); err != nil {
			t.Fatalf("seed %d: CheckText of %.300q: %v", seed, out, err)
		}
		input, seed = string(out), seed+1
	}
}

// covers: A4
func TestCheckTextAcceptsOwnOutput(t *testing.T) {
	t.Parallel()
	rules := scanner(t, "brambleton")
	many := func(count int, value func(i int) string) string {
		var out strings.Builder
		for i := range count {
			out.WriteString("at " + value(i) + ":80 end\n")
		}
		return out.String()
	}
	for name, c := range map[string]struct {
		input string
		seeds int64
	}{
		"every kind": {seeds: 20, input: strings.Join([]string{
			"2031-07-19T08:30:15.123+08:00 [19/Jul/2031:08:30:15 -0700] Jul  9 08:30:15 3:45 PM 2031年7月19日",
			textMail + "," + textIP + ":54321,fe80::1," + textURL + "," + textHost + ":5432,api.example.com",
			textMobile + " +1 202 555" + " 0123 " + textUUID + " 5a2b3c4d 0x12345678 5a2b3c4d.123456",
			"81234567 $81,234.56 -4821 1.234.567,89 12345ms acct81234567 1.2.81234567 0004821 7,8,81234567",
		}, "\n")},
		// What stays around a number must not make something else of its fake.
		"signs and units": {seeds: 5, input: "+4821 (+81,234) a+4821 x.+4821 +4821.5 4096B 4821b 12345 kB 48213e5"},
		"addresses":       {seeds: 2, input: many(1000, func(i int) string { return j("10.", strconv.Itoa(i/250), ".", strconv.Itoa(i%250), ".7") })},
		"hex strings":     {seeds: 2, input: many(2500, func(i int) string { return fmt.Sprintf("%08x", 0x5a2b0000+i) })},
		"uuids":           {seeds: 2, input: many(2500, func(i int) string { return fmt.Sprintf("1b4e28ba-2fa1-11d2-883f-%012x", 0x16d3cca42700+i) })},
		"decimals":        {seeds: 2, input: many(2500, func(i int) string { return fmt.Sprintf("81234.%04d1", i) })},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range c.seeds {
				checkOwnText(t, c.input, seed, rules)
			}
		})
	}
}

// A value that was replaced and still stands inside a word that stays.
// covers: A6
func TestTextRefusesWhatStays(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"number in a word": {"n 48213\n\nerr48213 x", []string{"line 3: number, replaced elsewhere"}},
		"domain in a file": {"at zq-team.example.com\nzq-team.example.com-access.log", []string{"line 2: domain, replaced elsewhere"}},
		"home path":        {"n 4821\nin /ho" + "me/zq/file", []string{"line 2: abs-path"}},
		// Replacing its digits would hide the rest of the token from the rules.
		"token": {"x\nvalue " + j("xox", "b-", "1234567890123-", "1234567890123-", "aB3dE5gH7jK9mN1pQ3sT5vW7"),
			[]string{"line 2: slack-bot-token"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := fake.Text([]byte(c.text), fake.Options{})
			var r *fake.Refusal
			if !errors.As(err, &r) || out != nil {
				t.Fatalf("Text gives %q, %v; want a refusal", out, err)
			}
			if !slices.Equal(r.Problems, c.want) {
				t.Errorf("problems %q, want %q", r.Problems, c.want)
			}
		})
	}
}
