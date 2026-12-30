package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFakeOutputPassesCheckPush(t *testing.T) {
	// covers: A3
	t.Parallel()
	phone := "139" + "00000000"
	made := "zq" + "-made-up-7"
	link := strings.Join([]string{"https:", "//bob:", made, "@", "zqmail.zz/a"}, "")
	doc, err := json.Marshal(map[string]any{
		"account_id": 731, "amount_id": 88123, "cost_no": []int{4, 88123}, "order_number": "zq-77-1",
		"amount": 88123.45, "shares": 918273, "balance": "8,123.75", "price": -0.000123456,
		"email": email, "site": link, "host": "10." + "1.2.3", "host6": "fe80:" + ":1",
		"phone": phone, "mobile": "+86 139" + "-0000-0000",
		"day": "2031-07-19", "at": "2031-07-19T08:30:15.123+08:00", "compact": "20310719",
		"name": word, "note": "write to " + email, "password": made, "passwordNumber": 731,
		"active": true, "none": nil, "empty": "",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := runFake(t, string(doc))
	out.want(t, "fake", 0, `"account_id": 990000001`, `"amount_id": 990000002`)

	repo, home := newRepo(t), newHome(t, "version = 1\n", word+"\n")
	commit(t, repo, "testdata/sample.json", out.out)
	got := checkPush(t, repo, home)
	got.want(t, "check-push", 0)
	// The IDs have nine digits, yet they are no amounts to remind of.
	if strings.Contains(got.err, "significant digits") {
		t.Errorf("check-push reminds of the fake document:\n%s\n%s", got.err, out.out)
	}
}
