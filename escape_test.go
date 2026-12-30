package privguard

import (
	"fmt"
	"testing"
)

// escapes are the ways a log or a JSON text writes what stands before a number
// without separating it by a byte of its own.
func escapes() map[string]string {
	const esc = "\x1b"
	return map[string]string{
		"newline":          `\n`,
		"tab":              `\t`,
		"return":           `\r`,
		"hexadecimal":      `\x3d`,
		"unicode":          `\u003d`,
		"percent space":    `%20`,
		"percent equals":   `%3D`,
		"percent newline":  `%0A`,
		"colour":           esc + `[31m`,
		"colour reset":     esc + `[m`,
		"colour as x1b":    `\x1b[1;32m`,
		"colour as u001b":  `\u001b[0m`,
		"colour as octal":  `\033[31m`,
		"several":          `\r\n\t`,
		"mixed":            `%20\n` + esc + `[1m`,
		"json two slashes": `\\n`,
	}
}

// redacted is line as the scanner masks it.
func redacted(t *testing.T, line string) string {
	t.Helper()
	sc, err := New(Config{NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	return sc.Redact(line)
}

// covers: A1
func TestPhoneRefusedAfterEscape(t *testing.T) {
	t.Parallel()
	plus := "+"
	numbers := map[string]string{
		"bare":         mobile(),
		"grouped":      mobile(" "),
		"country code": "86" + mobile(),
		"0086":         "0086" + mobile(),
		"plus86":       plus + "86 " + mobile("-"),
		"e164":         plus + "12025" + "550143",
	}
	for escape, before := range escapes() {
		for form, number := range numbers {
			line := "a\nmsg=" + before + number + " end"
			if n := phoneHits(t, line); n != 1 {
				t.Errorf("%s, %s: %d findings, want 1", escape, form, n)
			}
			want := "msg=" + before + "[redacted:phone] end"
			if got := redacted(t, "msg="+before+number+" end"); got != want {
				t.Errorf("%s, %s: masked as %q, want %q", escape, form, got, want)
			}
		}
	}
}

// covers: A2
func TestCardNumberRefusedAfterEscape(t *testing.T) {
	t.Parallel()
	numbers := map[string]string{
		"together":      madeUpCard("4", 16),
		"unionpay":      madeUpCard("62", 19),
		"grouped":       grouped(madeUpCard("51", 16), " ", 4, 4, 4),
		"hyphened":      grouped(madeUpCard("4", 16), "-", 4, 4, 4),
		"amex together": madeUpCard("37", 15),
	}
	for escape, before := range escapes() {
		for form, number := range numbers {
			line := "a\nmsg=" + before + number + " end"
			if got := cardLines(t, line); len(got) != 1 || got[0] != 2 {
				t.Errorf("%s, %s: found on lines %v, want 2", escape, form, got)
			}
			want := "msg=" + before + "[redacted:card-number] end"
			if got := redacted(t, "msg="+before+number+" end"); got != want {
				t.Errorf("%s, %s: masked as %q, want %q", escape, form, got, want)
			}
		}
	}
}

func TestEscapeBoundaryNeedsWholeEscape(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]string{
		"letter":               "n",
		"word":                 "item",
		"digit":                "9",
		"other backslash":      `\q`,
		"windows path":         `\bin`,
		"capital":              `\N`,
		"percent, no hex":      `%G`,
		"percent, one hex":     `%Ag`,
		"short unicode":        `\u00g`,
		"short hexadecimal":    `\xg`,
		"colour, no escape":    `[31m`,
		"colour, no final":     "\x1b[31",
		"not a colour code":    "\x1b[2K",
		"escape, then letters": `\nid`,
	} {
		for _, number := range []string{mobile(), "86" + mobile(), madeUpCard("4", 16)} {
			line := "msg=" + before + number + " end"
			if got := redacted(t, line); got != line {
				t.Errorf("%s: masked as %q", name, got)
			}
		}
	}
}

func TestPublishedValuesPassAfterEscape(t *testing.T) {
	t.Parallel()
	fake := "138" + "0000" + "0000"
	for escape, before := range escapes() {
		for _, number := range []string{
			fake, "86" + fake, "+86 138 " + "0000 " + "0000",
			"4111111111111111", "4242 4242 4242 4242", "378282246310005", "6200000000000005",
		} {
			line := "msg=" + before + number + " end"
			if got := redacted(t, line); got != line {
				t.Errorf("%s: masked as %q", escape, got)
			}
		}
	}
}

// covers: A4
func TestPhoneRefusedAfterPercentSign(t *testing.T) {
	t.Parallel()
	m := mobile()
	for name, before := range map[string]string{
		"bare": "%", "like": "name LIKE '%", "after a space escape": "%20", "after a newline escape": "%0A",
		"two signs": "%%",
	} {
		for form, number := range map[string]string{"together": m, "grouped": mobile(" "), "country code": "86" + m} {
			line := "msg=" + before + number + " end"
			if n := phoneHits(t, line); n != 1 {
				t.Errorf("%s, %s: %d findings, want 1", name, form, n)
			}
			if got := redacted(t, line); got != "msg="+before+"[redacted:phone] end" {
				t.Errorf("%s, %s: masked as %q", name, form, got)
			}
		}
	}
}

// covers: A5
func TestCardNumberRefusedAfterPercentSign(t *testing.T) {
	t.Parallel()
	numbers := map[string]string{
		"visa": madeUpCard("4", 16), "unionpay": madeUpCard("62", 19), "amex": madeUpCard("37", 15),
		"grouped": grouped(madeUpCard("51", 16), " ", 4, 4, 4),
	}
	for name, before := range map[string]string{
		"bare": "%", "like": "name LIKE '%", "after a space escape": "%20", "after a newline escape": "%0A",
	} {
		for form, number := range numbers {
			line := "msg=" + before + number + " end"
			if got := cardLines(t, line); len(got) != 1 {
				t.Errorf("%s, %s: %d findings, want 1", name, form, len(got))
			}
			if got := redacted(t, line); got != "msg="+before+"[redacted:card-number] end" {
				t.Errorf("%s, %s: masked as %q", name, form, got)
			}
		}
	}
}

// covers: A6
func TestPublishedValuesPassAfterPercentSign(t *testing.T) {
	t.Parallel()
	fake := "138" + "0000" + "0000"
	numbers := []string{
		fake, "86" + fake, "0086" + fake, "+86 138 " + "0000 " + "0000", "138 " + "0000 " + "0000",
		"4111111111111111", "4012888888881881", "4242424242424242", "4000056655665556",
		"5555555555554444", "2223003122003222", "5200828282828210", "5105105105105100",
		"378282246310005", "371449635398431", "6011111111111117", "6011000990139424", "6011981111111113",
		"36227206271667", "3566002020360505", "3530111333300000",
		"6200000000000005", "6200000000000047", "6205500000000000004",
		"4242 4242 4242 4242", "3782 822463 10005", "3622 720627 1667",
	}
	befores := []string{"%", `\n`, `\x36`, `\u0034`, "\x1b[31m"}
	for i := range 256 {
		befores = append(befores, fmt.Sprintf("%%%02X", i))
	}
	sc, err := New(Config{NoMarkers: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, before := range befores {
		for _, number := range numbers {
			line := "msg=" + before + number + " end"
			if got := sc.Redact(line); got != line {
				t.Errorf("%q before a published value: masked as %q", before, got)
			}
		}
	}
}
