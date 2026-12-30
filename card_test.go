package privguard

import (
	"strconv"
	"strings"
	"testing"
)

// madeUpCard is an invented number of length digits: prefix, sevens and the
// Luhn check digit. It is built at run time so that this file passes the scan.
func madeUpCard(prefix string, length int) string {
	body := prefix + strings.Repeat("7", length-len(prefix)-1)
	sum := 0
	for i := range len(body) {
		d := int(body[len(body)-1-i] - '0')
		if i%2 == 0 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return body + strconv.Itoa((10-sum%10)%10)
}

// cardLines are the lines of text on which the card rule reports.
func cardLines(t *testing.T, text string) []int {
	t.Helper()
	sc, err := New(Config{NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, f := range sc.ScanText("t", text) {
		if f.Kind == "card-number" && f.Rule == RuleIdentity {
			out = append(out, f.Line)
		}
	}
	return out
}

// covers: A1
func TestCardNumberRefusedPerIssuer(t *testing.T) {
	t.Parallel()
	for issuer, c := range map[string]struct {
		prefixes []string
		lengths  []int
	}{
		"unionpay":   {[]string{"62"}, []int{16, 17, 18, 19}},
		"visa":       {[]string{"4"}, []int{16}},
		"mastercard": {[]string{"51", "55", "2221", "2500", "2720"}, []int{16}},
		"amex":       {[]string{"34", "37"}, []int{15}},
		"jcb":        {[]string{"3528", "3589"}, []int{16}},
		"diners":     {[]string{"300", "305", "36", "38", "39"}, []int{14}},
		"discover":   {[]string{"6011", "644", "649", "65"}, []int{16}},
	} {
		for _, prefix := range c.prefixes {
			for _, length := range c.lengths {
				if len(cardLines(t, "pay with "+madeUpCard(prefix, length))) != 1 {
					t.Errorf("%s: prefix %s, length %d: not refused", issuer, prefix, length)
				}
			}
		}
	}
}

// flipCheck is number with another check digit.
func flipCheck(number string) string {
	last := int(number[len(number)-1] - '0')
	return number[:len(number)-1] + strconv.Itoa((last+1)%10)
}

// grouped writes number in groups of the given sizes, joined by sep.
func grouped(number, sep string, sizes ...int) string {
	var parts []string
	for _, n := range sizes {
		parts, number = append(parts, number[:n]), number[n:]
	}
	if number != "" {
		parts = append(parts, number)
	}
	return strings.Join(parts, sep)
}

// covers: A2
func TestCardNumberNeedsPrefixLengthGroupingAndLuhn(t *testing.T) {
	t.Parallel()
	visa, amex := madeUpCard("4", 16), madeUpCard("37", 15)
	diners, union := madeUpCard("36", 14), madeUpCard("62", 19)
	if len(cardLines(t, visa)) != 1 {
		t.Fatal("the control number is not refused")
	}
	bad := map[string]string{
		"luhn":             flipCheck(visa),
		"luhn amex":        flipCheck(amex),
		"two separators":   grouped(visa, "  ", 4, 4, 4),
		"mixed separators": grouped(visa[:8], " ", 4) + "-" + grouped(visa[8:], " ", 4),
		"dots":             grouped(visa, ".", 4, 4, 4),
		"two lines":        visa[:8] + "\n" + visa[8:],
		"halves":           grouped(visa, " ", 8),
		"4-4-8":            grouped(visa, " ", 4, 4),
		"6 and 10":         grouped(visa, " ", 6),
		"amex in fours":    grouped(amex, " ", 4, 4, 4),
		"diners in fours":  grouped(diners, " ", 4, 4, 4),
		"19 as 4-4-11":     grouped(union, " ", 4, 4),
	}
	for prefix, length := range map[string]int{
		"50": 16, "56": 16, "2220": 16, "2721": 16, "3527": 16, "3590": 16, "306": 14, "6012": 16, "643": 16, "63": 16, "1": 16, "9": 16,
	} {
		bad["prefix "+prefix] = madeUpCard(prefix, length)
	}
	for name, c := range map[string]struct {
		prefix string
		length int
	}{
		"unionpay 15": {"62", 15}, "unionpay 20": {"62", 20},
		"visa 13": {"4", 13}, "visa 15": {"4", 15}, "visa 19": {"4", 19},
		"mastercard 15": {"51", 15}, "mastercard 17": {"2221", 17},
		"amex 14": {"34", 14}, "amex 16": {"37", 16},
		"jcb 17": {"3528", 17}, "diners 15": {"36", 15}, "diners 16": {"300", 16}, "discover 19": {"65", 19},
	} {
		bad[name] = madeUpCard(c.prefix, c.length)
	}
	for name, line := range bad {
		if len(cardLines(t, "n "+line)) != 0 {
			t.Errorf("%s: taken for a card number", name)
		}
	}
}

// covers: A7
func TestCardNumberIgnoresTimestampsAndHashes(t *testing.T) {
	t.Parallel()
	if len(cardLines(t, madeUpCard("62", 19))) != 1 {
		t.Fatal("the control number is not refused")
	}
	for name, line := range map[string]string{
		"ms":         "ts=1735" + "300000000",
		"ns":         "ts=1735" + "300000000" + "000000",
		"ns grouped": "start 1735" + "300000123456789 end",
		"datetime":   "backup-2026" + "1229235959.sql",
		"datetime 2": "at 2026" + "1229235959",
		"short hash": "commit 3f2a9c1b",
		"hash":       "sha a3f" + madeUpCard("4", 16) + "bc9e",
		"hash tail":  madeUpCard("62", 18) + "ab",
		"hash head":  "de" + madeUpCard("51", 16),
	} {
		if len(cardLines(t, line)) != 0 {
			t.Errorf("%s: taken for a card number", name)
		}
	}
}

// covers: A3
func TestCardNumberBoundaries(t *testing.T) {
	t.Parallel()
	n := madeUpCard("62", 16)
	g := grouped(n, "-", 4, 4, 4)
	for name, line := range map[string]string{
		"chinese":          "卡号" + n + "请核对",
		"chinese comma":    "付款，" + n + "，完成。",
		"quoted":           `{"card":"` + n + `"}`,
		"brackets":         "(" + n + ")",
		"sentence end":     "paid with " + n + ".",
		"after colon":      "card:" + n,
		"after a dash":     "卡-" + n + "- end",
		"other numbers":    "1234 " + n + " 99",
		"point, no number": "v." + n,
	} {
		if len(cardLines(t, line)) != 1 {
			t.Errorf("%s: not refused", name)
		}
	}
	for name, line := range map[string]string{
		"letter before":     "a" + n,
		"letter after":      n + "b",
		"underscore before": "id_" + n,
		"underscore after":  n + "_bak",
		"longer before":     "9" + n,
		"longer after":      n + "9",
		"decimal":           "0." + n,
		"fraction":          n + ".25",
		"serial before":     "AB-" + n,
		"serial after":      n + "-X",
		"serial numbers":    "2026-" + n,
		"uuid":              "00000000-" + g + "-abcdef000000",
		"grouped serial":    g + "-01",
		"grouped after sn":  "SN-" + g,
		"grouped decimal":   grouped(n, " ", 4, 4, 4) + ".5",
	} {
		if len(cardLines(t, line)) != 0 {
			t.Errorf("%s: taken for a card number", name)
		}
	}
}

// covers: A1
func TestCardNumberRefusedWhenGrouped(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		number string
		sizes  []int
	}{
		"16 in fours":     {madeUpCard("4", 16), []int{4, 4, 4}},
		"mastercard":      {madeUpCard("51", 16), []int{4, 4, 4}},
		"amex":            {madeUpCard("34", 15), []int{4, 6}},
		"diners":          {madeUpCard("36", 14), []int{4, 6}},
		"17 as 4-4-4-4-1": {madeUpCard("62", 17), []int{4, 4, 4, 4}},
		"18 as 4-4-4-4-2": {madeUpCard("62", 18), []int{4, 4, 4, 4}},
		"19 as 4-4-4-4-3": {madeUpCard("62", 19), []int{4, 4, 4, 4}},
		"17 as 6-11":      {madeUpCard("62", 17), []int{6}},
		"19 as 6-13":      {madeUpCard("62", 19), []int{6}},
	} {
		for _, sep := range []string{" ", "-"} {
			number := grouped(c.number, sep, c.sizes...)
			for _, line := range []string{number, "卡号：" + number + "。", "no 12 " + number + " 34"} {
				if strings.HasPrefix(line, "no") && sep == "-" {
					line = "no 12 " + number + " cvv"
				}
				if len(cardLines(t, "first\n"+line)) != 1 {
					t.Errorf("%s, separator %q: not refused in a line of %d bytes", name, sep, len(line))
				}
			}
		}
	}
	number := grouped(madeUpCard("4", 16), " ", 4, 4, 4)
	if got := Redact("card " + number + " end"); got != "card [redacted:card-number] end" {
		t.Errorf("redacted: %q", got)
	}
	if Hint("card-number") == "" {
		t.Error("no hint")
	}
}

// covers: A4
func TestPublishedTestCardsPass(t *testing.T) {
	t.Parallel()
	published := []string{
		"4111111111111111", "4012888888881881", "4242424242424242", "4000056655665556",
		"5555555555554444", "2223003122003222", "5200828282828210", "5105105105105100",
		"378282246310005", "371449635398431", "6011111111111117", "6011000990139424",
		"6011981111111113", "36227206271667", "3566002020360505", "3530111333300000",
		"6200000000000005", "6200000000000047", "6205500000000000004",
	}
	for _, n := range published {
		sizes := map[int][]int{14: {4, 6}, 15: {4, 6}, 16: {4, 4, 4}, 19: {4, 4, 4, 4}}[len(n)]
		forms := []string{n, grouped(n, " ", sizes...), grouped(n, "-", sizes...)}
		if len(n) == 19 {
			forms = append(forms, grouped(n, " ", 6), grouped(n, "-", 6))
		}
		for _, form := range forms {
			// The digits after it make no other number of the listed one.
			for _, line := range []string{form, "测试卡 " + form + " 123", form + " 12 30"} {
				if len(cardLines(t, line)) != 0 {
					t.Errorf("a published number ending in %s is refused", n[len(n)-4:])
				}
			}
		}
	}
	// Only the whole number is listed.
	if len(cardLines(t, madeUpCard("411111111111", 16))) != 1 {
		t.Error("a number that shares its first digits with a listed one passes")
	}
}
