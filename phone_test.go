package privguard

import (
	"strings"
	"testing"
)

// The numbers are built at run time so that this file passes the scan.
func mobile(seps ...string) string {
	sep := ""
	if len(seps) > 0 {
		sep = seps[0]
	}
	return strings.Join([]string{"139", "0000", "0000"}, sep)
}

func phoneHits(t *testing.T, line string) int {
	t.Helper()
	sc, err := New(Config{NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range sc.ScanText("t", line) {
		if f.Kind == "phone" && f.Rule == RuleIdentity {
			n++
		}
	}
	return n
}

func TestPhoneNumbersAreFound(t *testing.T) {
	t.Parallel()
	plus := "+"
	for name, line := range map[string]string{
		"bare":             mobile(),
		"spaces":           "call " + mobile(" ") + " now",
		"dashes":           "tel: " + mobile("-"),
		"plus86":           plus + "86" + mobile(),
		"plus86 spaced":    plus + "86 " + mobile(" "),
		"plus86 dashed":    plus + "86-" + mobile("-"),
		"86 no plus":       "86" + mobile(),
		"0086":             "0086" + mobile(),
		"quoted":           `{"phone":"` + mobile() + `"}`,
		"underscore":       "phone_" + mobile() + "_bak",
		"chinese":          "手机" + mobile() + "。",
		"sentence end":     "my number is " + mobile() + ".",
		"e164":             plus + "12025" + "550143",
		"e164 grouped":     plus + "44 20 7946" + " 0958",
		"e164 dashed":      plus + "1-202-" + "555-0143",
		"tel uri":          "tel:" + plus + "4930" + "23125000",
		"near fake":        "138" + "0000" + "0001",
		"after assignment": "PHONE=" + mobile(),
	} {
		if phoneHits(t, line) == 0 {
			t.Errorf("%s: not found", name)
		}
	}
}

func TestPhoneRuleSkipsOtherNumbers(t *testing.T) {
	t.Parallel()
	m, plus := mobile(), "+"
	for name, line := range map[string]string{
		"longer before":  "9" + m,
		"longer after":   m + "9",
		"order id":       "order 2026" + m + "0001",
		"hash":           "sha a3f" + m + "bc9e",
		"hex tail":       m + "ab",
		"ms timestamp":   "ts=1735" + "300000000",
		"us timestamp":   "ts=1735" + "300000000000",
		"decimal":        "ratio 0." + m,
		"fraction":       m + ".25",
		"uuid":           "550e8400-e29b-41d4-a716-" + "139000000000",
		"version meta":   "v1.2.3" + plus + "20261227120000",
		"timezone":       "2026-12-27 10:00:00 " + plus + "0800",
		"second digit 2": "12" + "000000000",
		"short plus":     plus + "1234567",
		"long plus":      plus + "1234567890123456",
		"sum":            "a" + plus + "123456789",
		"fake":           "138" + "0000" + "0000",
		"fake plus86":    plus + "86 138 " + "0000 " + "0000",
		"fake dashed":    "138-" + "0000-" + "0000",
	} {
		if n := phoneHits(t, line); n != 0 {
			t.Errorf("%s: %d hit(s)", name, n)
		}
	}
}

func TestPhoneFindingHasHintAndRedacts(t *testing.T) {
	t.Parallel()
	if Hint("phone") == "" {
		t.Error("no hint for phone")
	}
	if got := Redact("call " + mobile()); strings.Contains(got, "0000") {
		t.Errorf("not redacted: %q", got)
	}
}

// "icon" + "@2x.png" is a file name, not an address; a numeric mail domain is one.
func TestEmailRuleSkipsScaledAssetNames(t *testing.T) {
	t.Parallel()
	sc, err := New(Config{NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{j("icon", "@", "2x.png"), j("img/logo", "@", "3x.jpg"), j("v", "@", "1.tf")} {
		if got := sc.ScanText("t", name); len(got) != 0 {
			t.Errorf("%s: %s", name, describe(&Refusal{Findings: got}))
		}
	}
	for _, addr := range []string{j("qa", "@", "163.zz"), j("qa", "@", "2x.zz")} {
		if got := sc.ScanText("t", addr); len(got) == 0 {
			t.Errorf("an address was not found: domain of %d bytes", len(addr))
		}
	}
}
