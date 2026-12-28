package fake_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/fake"
)

func TestRecognisesOwnOutput(t *testing.T) {
	// covers: A5
	t.Parallel()
	// Each value is invented; those a rule would refuse are assembled.
	mail := strings.Join([]string{"qa", "@", "zqmail", ".", "zz"}, "")
	mobile := "139" + strings.Repeat("0", 8)
	record := `{"status":"Zorptown","accountId":81234567,"ids":[81234567,81234568],"order_no":"ZQ-77","number":"81234567",` +
		`"who":"Quillfeather","password":"zq hunter","pwd":["81234.5","` + mail + `"],"mail":"` + mail + `",` +
		`"site":"https://zqsite.zz/a","ip":"192.0.2.77","ip6":"2001:db8::77","tel":"` + mobile + `",` +
		`"when":"2031-07-19T08:30:00+08:00","at":"11:45 PM","day":"20310719","long":"Jan 2, 2031","count":12,"big":81234567,` +
		`"price":81234.5,"small":-0.000123456,"text_number":"77,665.10","none":null,"yes":true,"empty":"","deep":[[{"x":"y"}]]}`
	// More values of one kind than there are documentation addresses.
	var many []string
	for i := range 1000 {
		many = append(many, `"10.0.`+strconv.Itoa(i/250)+`.`+strconv.Itoa(i%250)+`"`)
	}
	for name, c := range map[string]struct {
		input string
		jsonl bool
		keep  []string
		kept  []string
	}{
		"every kind":  {input: record},
		"kept fields": {input: record, keep: []string{"status", "who", "who"}, kept: []string{"status", "who"}},
		"lines":       {input: record + "\n\n" + record + "\r\n", jsonl: true, keep: []string{"status"}, kept: []string{"status"}},
		"a leaf":      {input: `"Quillfeather"`},
		"many":        {input: "[" + strings.Join(many, ",") + "]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for seed := range int64(20) {
				out, err := fake.JSON([]byte(c.input), fake.Options{Seed: seed, Keep: c.keep, JSONL: c.jsonl})
				if err != nil {
					t.Fatalf("JSON: %v", err)
				}
				kept, ok := fake.Conforms(out, c.jsonl, c.keep)
				if !ok || !slices.Equal(kept, c.kept) {
					t.Fatalf("seed %d: %v, %q, want true, %q of:\n%s", seed, ok, kept, c.kept, out)
				}
			}
		})
	}
}
