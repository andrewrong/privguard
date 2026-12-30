package main

import (
	"strconv"
	"strings"
	"testing"
)

// madeUpCard is an invented 16-digit number with a right check digit, built at
// run time so that this file passes the scan.
func madeUpCard() string {
	body := "62" + strings.Repeat("7", 13)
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

// covers: A5
func TestCardNumberRefusedByEveryCommand(t *testing.T) {
	t.Parallel()
	number := madeUpCard()
	spaced := strings.Join([]string{number[:4], number[4:8], number[8:12], number[12:]}, " ")
	repo := newRepo(t)
	home := newHome(t, "version = 1\n", word+"\n")
	commit(t, repo, "b.txt", "first\ncard "+spaced+"\n")
	for name, c := range map[string]struct {
		got   result
		place string
	}{
		"check-text": {invoke(t, repo, "first\ncard "+number+"\n", nil, "check-text", "--home", home), "stdin:2: "},
		"scan":       {invoke(t, t.TempDir(), "", nil, "scan", "--home", home, repo), "b.txt@"},
		"check-push": {checkPush(t, repo, home), "b.txt@"},
	} {
		c.got.want(t, name, 1, c.place, "card-number [P2]", "fix:", "bank card number")
		all := c.got.out + c.got.err
		if strings.Contains(all, number) || strings.Contains(all, spaced) || strings.Contains(all, number[12:]) {
			t.Errorf("%s: the output repeats the number:\n%s", name, all)
		}
	}
}
