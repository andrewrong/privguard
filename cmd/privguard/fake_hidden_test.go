package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// covers: A3
func TestFakeCheckRefusesKeepHiddenOutOfRange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fakeOut(t, dir, `{"who":"Zorptown"}`, "a.fake.json").want(t, "out", 0)
	meta := read(t, dir, "a.fake.meta.json")
	sumLine := regexp.MustCompile(`"sha256"`)
	for _, hidden := range []int{-1, -424242, 1000, 81234567} {
		write(t, dir, "a.fake.meta.json", sumLine.ReplaceAllString(meta, fmt.Sprintf(`"keep_hidden": %d, "sha256"`, hidden)))
		got := invoke(t, dir, "", nil, "fake", "--check", "a.fake.json")
		got.want(t, strconv.Itoa(hidden), 1, "a.fake.json: the manifest cannot be read")
		if strings.Contains(got.out+got.err, strconv.Itoa(hidden)) {
			t.Errorf("%d is repeated:\n%s%s", hidden, got.out, got.err)
		}
	}
}

// fake writes no manifest that it could not read itself.
func TestFakeOutRefusesMoreHiddenNamesThanItReads(t *testing.T) {
	// Names that look like data are counted in keep_hidden.
	t.Parallel()
	run := func(n int) (string, result) {
		dir := t.TempDir()
		var fields, keep []string
		for i := range n {
			name := "order " + strconv.Itoa(81230000+i)
			fields = append(fields, `"`+name+`":1`)
			keep = append(keep, "--keep", name)
		}
		return dir, fakeOut(t, dir, "{"+strings.Join(fields, ",")+"}", "a.fake.json", keep...)
	}
	dir, got := run(999)
	got.want(t, "999 names", 0)
	invoke(t, dir, "", nil, "fake", "--check", "a.fake.json").want(t, "check", 0)

	dir, got = run(1000)
	got.want(t, "1000 names", 2, "more than 999 kept names")
	if left := snapshot(t, dir); len(left) != 0 {
		t.Errorf("files are written: %d", len(left))
	}
}
