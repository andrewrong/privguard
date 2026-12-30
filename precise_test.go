package privguard

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// covers: A5
func TestPreciseAmountBoundaries(t *testing.T) {
	t.Parallel()
	n := j("123", "45") // invented, more than three significant digits
	// Each entry is one added file of one line; want says whether it is reminded.
	cases := []struct {
		file, line string
		want       bool
	}{
		// test paths
		{"test/a.txt", j("amount: ", n), true},
		{"pkg/tests/a.txt", j("amount: ", n), true},
		{"testdata/a.txt", j("amount: ", n), true},
		{"fixtures/x/a.txt", j("amount: ", n), true},
		{"web/__tests__/a.js", j("amount: ", n), true},
		{"pkg/a_test.go", j("amount := ", n), true},
		{"test_a.sh", j("amount=", n), true},
		{"web/a.test.ts", j("amount: ", n), true},
		{"web/a.spec.ts", j("amount: ", n), true},
		// not test paths
		{"a.txt", j("amount: ", n), false},
		{"contest/a.txt", j("amount: ", n), false},
		{"testing/a.txt", j("amount: ", n), false},
		{"pkg/latest.go", j("amount := ", n), false},
		// fields
		{"testdata/f1.json", j(`{"totalCost": "`, n, `"}`), true},
		{"testdata/f2.json", j(`{"AMT": -`, n, `}`), true},
		{"testdata/f3.txt", j("avg-cost = ¥12,", "345.00"), true},
		{"testdata/f4.txt", j("Shares=+", n), true},
		{"testdata/f5.txt", j("order_qty: '", n, "'"), true},
		{"testdata/f6.txt", j("QUANTITY:", n), true},
		{"testdata/f7.txt", j("cashBalance: $-", "1.2345"), true},
		{"testdata/f8.json", j(`{"持仓金额": "`, n, `"}`), true},
		{"testdata/f9.txt", j("股数=", n, "股"), true},
		{"testdata/f10.txt", j("数量: ", n), true},
		{"testdata/f11.txt", j("总成本: ￥", n), true},
		{"testdata/f12.txt", j("余额: ", n), true},
		{"testdata/g1.txt", j("price: ", n), false},
		{"testdata/g2.txt", j("discount: ", n), false},
		{"testdata/g3.txt", j("costume: ", n), false},
		{"testdata/g4.txt", j("amount is ", n), false},
		{"testdata/g5.txt", j("amount == ", n), false},
		{"testdata/g6.txt", j("amount: total, id: ", n), false},
		{"testdata/g7.csv.txt", j("amount,", n), false},
		// significant digits
		{"testdata/n1.txt", "amount: 123", false},
		{"testdata/n2.txt", j("amount: 1,230,", "000.00"), false},
		{"testdata/n3.txt", j("amount: 0.000", "123"), false},
		{"testdata/n4.txt", j("amount: -100", "000"), false},
		{"testdata/n5.txt", j("amount: 1.23", "e9"), false},
		{"testdata/n6.txt", j("amount: 10", "01"), true},
		{"testdata/n7.txt", j("amount: 12.", "34"), true},
		{"testdata/n8.txt", j("amount: 123, cost: ", n), true},
	}
	r := pushRepo(t, map[string]string{"a.md": "one\n", "a.go": "package a\n", "a.js": "\n", "a.ts": "\n", "a.sh": "\n"})
	r.git("checkout", "-q", "-b", "work")
	files := map[string]string{}
	var want []string
	for _, c := range cases {
		files[c.file] = c.line + "\n"
		if c.want {
			want = append(want, c.file+":1")
		}
	}
	// The reminder lists at most 20 places, so the cases are pushed in groups.
	var got []string
	at := regexp.MustCompile(`(?m)^\S+:\d+$`)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for i, group := range slices.Collect(slices.Chunk(names, 10)) {
		add := map[string]string{}
		for _, name := range group {
			add[name] = files[name]
		}
		branch := fmt.Sprintf("part%d", i)
		r.git("checkout", "-q", "-b", branch, "main")
		r.commit("add", noreplyAddr, add)
		var said []string
		err := r.push(PushCheck{Warn: func(s string) { said = append(said, s) }}, r.line("refs/heads/"+branch, zeroID))
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, at.FindAllString(strings.Join(said, "\n"), -1)...)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("reminded:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
