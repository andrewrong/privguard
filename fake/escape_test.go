package fake_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

func TestTextNumbersAfterEscapeStayHandled(t *testing.T) {
	t.Parallel()
	phone := j("139", "0000", "0000")
	card := madeCard("4", 16)
	for name, before := range map[string]string{
		"newline":         `\n`,
		"tab":             `\t`,
		"hexadecimal":     `\x3d`,
		"unicode":         `\u003d`,
		"percent space":   `%20`,
		"percent equals":  `%3D`,
		"colour":          "\x1b[31m",
		"colour as x1b":   `\x1b[1;32m`,
		"colour as u001b": `\u001b[0m`,
		"colour as octal": `\033[31m`,
		"several":         `\r\n%20`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := fakeText(t, "a="+before+phone+" b="+before+card, 1)
			want := "a=" + before + j("138", "0000", "0000") + " b=" + before + publicCard
			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
			if err := fake.CheckText([]byte(got), fake.Options{}); err != nil {
				t.Errorf("CheckText: %v", err)
			}
		})
	}
}

// docs/design.md (Plain text) says this of the percent escapes Text does not
// read as escapes.
func TestTextNumbersAfterOtherPercentEscapes(t *testing.T) {
	t.Parallel()
	phone := j("139", "0000", "0001")
	fakePhone := j("138", "0000", "0000")
	for name, c := range map[string]struct{ in, want string }{
		"phone as hexadecimal":  {"%0A" + phone, "%0000000000001"},
		"phone as integer":      {"%09" + phone, "%990000001"},
		"card as hexadecimal":   {"%0A" + madeCard("4", 16), "%000000000000000001"},
		"card as integer":       {"%09" + madeCard("4", 16), "%990000001"},
		"phone in groups":       {"%0A" + j("139", " 5551", " 5552"), "%0A139 990000001 990000002"},
		"country code":          {"%0A" + j("+", "86", phone), "%0A" + j("+", fakePhone)},
		"refused, few digits":   {"%0A" + j("139", " 0000", " 0001"), ""},
		"refused, other nation": {"%0A" + j("+", "1202", "5550143"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := fake.Text([]byte("a="+c.in), fake.Options{Seed: 1})
			if c.want == "" {
				if refusal := (*fake.Refusal)(nil); !errors.As(err, &refusal) || got != nil {
					t.Errorf("got %q, %v, want a refusal", got, err)
				}
				return
			}
			if err != nil || string(got) != "a="+c.want {
				t.Errorf("got %q, %v, want %q", got, err, "a="+c.want)
			}
		})
	}
}

// The output of Text passed before the scanner read a number after an escape in
// two ways, so no red was possible.
func TestTextAfterPercentSignPassesCheck(t *testing.T) {
	t.Parallel()
	numbers := []string{
		j("139", "0000", "0000"), j("139", " 0000", " 0000"), j("+", "86139", "0000", "0000"),
		madeCard("4", 16), madeCard("51", 16), madeCard("2221", 16), madeCard("37", 15), madeCard("62", 19),
		publicCard, "3530111333300000", "990000001",
	}
	befores := []string{"%", `\n`, `\x36`, "\x1b[31m"}
	for i := range 256 {
		befores = append(befores, fmt.Sprintf("%%%02X", i))
	}
	var refused int
	for _, before := range befores {
		for _, number := range numbers {
			in := "a=" + before + number + " end"
			got, err := fake.Text([]byte(in), fake.Options{Seed: 1})
			if refusal := (*fake.Refusal)(nil); errors.As(err, &refusal) {
				refused++
				t.Logf("refused %q: %v", in, err)
				continue
			}
			if err != nil {
				t.Fatalf("Text of %q: %v", in, err)
			}
			if err := fake.CheckText(got, fake.Options{}); err != nil {
				t.Errorf("CheckText of %q from %q: %v", got, in, err)
			}
		}
	}
	t.Log("refused", refused)
}
