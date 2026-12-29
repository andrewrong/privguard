package fake_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

// publicCard is the published test number every card number becomes.
const publicCard = "4111111111111111"

// madeCard is an invented number of length digits: prefix, sevens and the Luhn
// check digit. It is built at run time so that this file passes the scan.
func madeCard(prefix string, length int) string {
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

// inGroups writes number in groups of the given sizes and the rest, joined by
// sep.
func inGroups(number, sep string, sizes ...int) string {
	var parts []string
	for _, n := range sizes {
		parts, number = append(parts, number[:n]), number[n:]
	}
	if number != "" {
		parts = append(parts, number)
	}
	return strings.Join(parts, sep)
}

// covers: A1
func TestTextReplacesCardNumber(t *testing.T) {
	t.Parallel()
	visa, amex := madeCard("4", 16), madeCard("37", 15)
	diners, union := madeCard("36", 14), madeCard("62", 19)
	wantText(t, [][2]string{
		{"card " + visa + " end", "card " + publicCard + " end"},
		{"卡号：" + inGroups(visa, " ", 4, 4, 4) + "。", "卡号：" + publicCard + "。"},
		{"pay=" + inGroups(madeCard("51", 16), "-", 4, 4, 4) + ";ok", "pay=" + publicCard + ";ok"},
		{"amex " + inGroups(amex, " ", 4, 6) + " cvv 123", "amex " + publicCard + " cvv 123"},
		{"diners " + inGroups(diners, "-", 4, 6), "diners " + publicCard},
		{inGroups(union, " ", 4, 4, 4, 4), publicCard},
		{inGroups(union, " ", 6) + "\t" + union, publicCard + "\t" + publicCard},
		{"no 12 " + inGroups(visa, " ", 4, 4, 4) + " 34", "no 12 " + publicCard + " 34"},
		{`{"card":"` + visa + `"}` + "\r", `{"card":"` + publicCard + `"}` + "\r"},
		{`first\n` + inGroups(visa, " ", 4, 4, 4), `first\n` + publicCard},
	})
}

// covers: A3
func TestCheckTextRefusesCardNumber(t *testing.T) {
	t.Parallel()
	visa, amex := madeCard("4", 16), madeCard("34", 15)
	for name, number := range map[string]string{
		"together": visa,
		"spaces":   inGroups(visa, " ", 4, 4, 4),
		"hyphens":  inGroups(amex, "-", 4, 6),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := checkRefusal(t, "clean\nsee "+number+" here\n", fake.Options{})
			if !slices.Equal(got, []string{"line 2: card-number"}) {
				t.Errorf("problems %q", got)
			}
		})
	}
}

// covers: A2
func TestTextKeepsPublishedTestCard(t *testing.T) {
	t.Parallel()
	text := strings.Join([]string{
		"a " + publicCard + " b",
		"4242 4242 4242 4242 cvv 123",
		"3782-822463-10005",
		"3622 720627 1667",
		"卡号 6200 0000 0000 0005。",
		"620550 0000000000004",
	}, "\n")
	if got := fakeText(t, text, 1); got != text {
		t.Errorf("got  %q\nwant %q", got, text)
	}
	if err := fake.CheckText([]byte(text), fake.Options{}); err != nil {
		t.Errorf("CheckText: %v", err)
	}
}

// Kept short numbers begin like a card or could be a group of one; the long
// ones beside them become numeric IDs, which fit no grouping of a card.
func TestTextNumbersNeverFormCard(t *testing.T) {
	t.Parallel()
	var lines []string
	for _, short := range []string{"4000", "5100", "6200", "3400", "3600", "620000", "621000", "123", "7"} {
		for _, sep := range []string{" ", "-"} {
			long := "81234567"
			lines = append(lines,
				short+sep+long,
				long+sep+short,
				strings.Join([]string{short, short, short, long, short}, sep),
				strings.Join([]string{short, long, long, long}, sep),
				short+sep+"81234567890"+sep+short,
				short+sep+madeCard("4", 16)+sep+short)
		}
	}
	for seed := range int64(20) {
		checkOwnText(t, strings.Join(lines, "\n"), seed, nil)
	}
}

func TestJSONReplacesCardNumber(t *testing.T) {
	t.Parallel()
	visa := madeCard("4", 16)
	grouped := inGroups(visa, " ", 4, 4, 4)
	in := `{"pay":"` + visa + `","note":"` + grouped + `","number":` + visa + `,"card_no":"` + grouped +
		`","account_id":` + visa + `,"list":["` + inGroups(visa, "-", 4, 4, 4) + `",` + madeCard("37", 15) + `]}`
	for seed := range int64(5) {
		out := mustFake(t, in, seed)
		for _, part := range []string{visa, grouped, inGroups(visa, "-", 4, 4, 4), madeCard("37", 15), "7777"} {
			if strings.Contains(out, part) {
				t.Errorf("seed %d: a card number stays in\n%s", seed, out)
			}
		}
		if err := fake.Check([]byte(out), fake.Options{}); err != nil {
			t.Errorf("seed %d: Check: %v", seed, err)
		}
	}
}
