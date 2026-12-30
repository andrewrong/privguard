package main

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/andrewrong/privguard/internal/exam"
)

// gitleaksRules is the number of rules in the vendored rule file.
const gitleaksRules = 222

var selftestSummary = regexp.MustCompile(`selftest: (\d+) exams passed; gitleaks rules: (\d+) with a sample, (\d+) without`)

// covers: A1
func TestSelftestPasses(t *testing.T) {
	r := wholeSelftest(t)
	r.want(t, "selftest", 0)
	m := selftestSummary.FindStringSubmatch(r.out)
	if m == nil {
		t.Fatalf("no summary: %q %q", r.out, r.err)
	}
	exams, _ := strconv.Atoi(m[1])
	with, _ := strconv.Atoi(m[2])
	without, _ := strconv.Atoi(m[3])
	set, err := exam.Load(exam.Files())
	if err != nil {
		t.Fatal(err)
	}
	if exams != len(set.Cases) || with < 9 || with+without != gitleaksRules {
		t.Errorf("summary %q: want exams, at least 9 rules with a sample and %d rules in all", m[0], gitleaksRules)
	}
}
