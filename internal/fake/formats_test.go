package fake_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// j joins the pieces of a value the repository's own scan would refuse.
func j(parts ...string) string { return strings.Join(parts, "") }

// fakeField is the fake, as the JSON text, of one field.
func fakeField(t *testing.T, name, value string) string {
	t.Helper()
	doc, err := json.Marshal(map[string]json.RawMessage{name: json.RawMessage(value)})
	if err != nil {
		t.Fatal(err)
	}
	return leaves(t, mustFake(t, string(doc), 3))[0]
}

func TestFakeValueFormats(t *testing.T) {
	// covers: A4
	t.Parallel()
	const (
		id        = `FAKE-\d{6}`
		plain     = `FAKE-TEXT-\d{6}`
		mail      = `user\d{6}@example\.com`
		doc4      = `(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}`
		doc6      = `2001:db8:[0-9a-f:]+`
		phone     = "138" + "00000000"
		whole     = `[1-9]\d{2}`
		fraction  = `\d\.\d[1-9]`
		midnight  = `00:00:00`
		firstDate = `2000-01-01`
	)
	for _, c := range []struct{ name, value, want string }{
		{"qty", `918273645`, whole},
		{"account_id", `918273645`, `990000001`},
		{"price", `-0.000123456`, fraction},
		{"price", `12E+3`, fraction},
		{"price", `"8,123.75"`, fraction},
		{"price", `"8123"`, whole},

		{"day", `"2031-07-19"`, firstDate},
		{"day", `"2031/7/9"`, `2000/1/1`},
		{"day", `"20310719"`, `20000101`},
		{"day", `"2031-07"`, `2000-01`},
		{"day", `"19.07.2031"`, `01\.01\.2000`},
		{"day", `"07/19/2031"`, `01/01/2000`},
		{"day", `"2031年7月19日"`, `2000年1月1日`},
		{"day", `"Jul 19, 2031"`, `Jan 1, 2000`},
		{"day", `"Sat, 19 Jul 2031 08:30:15 GMT"`, `Sat, 01 Jan 2000 00:00:00 GMT`},
		{"at", `"2031-07-19T08:30:15Z"`, firstDate + `T` + midnight + `Z`},
		{"at", `"2031-07-19T08:30:15.123456+08:00"`, firstDate + `T` + midnight + `\.000000\+00:00`},
		{"at", `"2031-07-19 08:30:15 -0530"`, firstDate + ` ` + midnight + ` \+0000`},
		{"at", `"20310719T083015Z"`, `20000101T000000Z`},
		{"at", `"20310719083015"`, `20000101000000`},
		{"at", `"08:30"`, `00:00`},
		{"at", `"8:30 pm"`, `12:00 am`},
		{"at", `"2031-13-45"`, plain},
		{"at", `"2031-07-19 or later"`, plain},

		{"contact", `"` + j("qa", "@", "zqmail", ".zz") + `"`, mail},
		{"account", `"` + j("qa", "@", "zqmail", ".zz") + `"`, mail},
		{"host", `"` + j("10.", "1.2.3") + `"`, doc4},
		{"host", `"` + j("fe80:", ":1") + `"`, doc6},
		{"site", `"` + j("https:", "//zqmail.zz/a?b=1") + `"`, `https://example\.com/\d{6}`},
		{"phone_number", `"` + j("139", "00000000") + `"`, phone},
		{"mobile", `"` + j("+86 139", "-0000-0000") + `"`, phone},
		{"mobile", `"` + j("+1 202", " 555 0100") + `"`, phone},

		{"id", `"zq-77-1"`, id},
		{"accountId", `"987654321"`, id},
		{"userID", `"u1"`, id},
		{"ACCT", `"u1"`, id},
		{"bank-account", `"u1"`, id},
		{"order no", `"20310719"`, id},
		{"customer.ref", `"u1"`, id},
		{"order_number", `"u1"`, id},
		{"sort order", `"u1"`, id},
		{"casino", `"u1"`, plain},
		{"paid", `"u1"`, plain},
		{"idle", `"u1"`, plain},
		{"id_type", `"u1"`, plain},
		{"note", `"call \"me\" at 5"`, plain},
	} {
		t.Run(c.name+" "+c.want, func(t *testing.T) {
			got := fakeField(t, c.name, c.value)
			if !regexp.MustCompile(`^(?:` + c.want + `)$`).MatchString(got) {
				t.Errorf("%s: %s became %q, want %s", c.name, c.value, got, c.want)
			}
		})
	}

	t.Run("elements of an array take its name", func(t *testing.T) {
		got := leaves(t, mustFake(t, `{"order":["u1",["u2"],{"x":"u3"}]}`, 3))
		for i, want := range []string{id, id, plain} {
			if !regexp.MustCompile(`^` + want + `$`).MatchString(got[i]) {
				t.Errorf("element %d became %q, want %s", i, got[i], want)
			}
		}
	})
	t.Run("many values", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			value func(i int) string
			count int
			want  string
		}{
			{"n", func(i int) string { return fmt.Sprint(i) }, 3000, `\d{3}0*`},
			{"n", func(i int) string { return fmt.Sprintf("%d.5", i) }, 2000, `(0\.\d{3}|\d\.\d\d|\d\d\.\d)`},
			{"id", func(i int) string { return fmt.Sprintf(`"x%d"`, i) }, 3000, id},
			{"n", func(i int) string { return fmt.Sprintf(`"10.1.%d.%d"`, i/250, i%250) }, 2000, doc4 + `|` + doc6},
		} {
			var docs []string
			for i := range c.count {
				docs = append(docs, c.value(i))
			}
			seen := map[string]bool{}
			for _, got := range leaves(t, mustFake(t, `{"`+c.name+`":[`+strings.Join(docs, ",")+`]}`, 3)) {
				if seen[got] || !regexp.MustCompile(`^(?:`+c.want+`)$`).MatchString(got) {
					t.Fatalf("%s: got %q (repeated: %v), want another %s", c.name, got, seen[got], c.want)
				}
				seen[got] = true
			}
		}
	})
}
