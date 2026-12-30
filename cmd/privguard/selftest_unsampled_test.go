package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// covers: A5
func TestSelftestListsUnsampledRules(t *testing.T) {
	r := wholeSelftest(t)
	r.want(t, "selftest --unsampled", 0, "pkcs12-file (has no expression and never hits)")
	m := selftestSummary.FindStringSubmatch(r.out)
	if m == nil {
		t.Fatalf("no summary:\n%s%s", r.out, r.err)
	}
	with, _ := strconv.Atoi(m[2])
	without, _ := strconv.Atoi(m[3])

	set, err := gitleaks.Load()
	if err != nil {
		t.Fatal(err)
	}
	all := set.AllIDs()
	var listed []string
	for line := range strings.Lines(r.out) {
		if id, _, _ := strings.Cut(strings.TrimSpace(line), " "); slices.Contains(all, id) {
			listed = append(listed, id)
		}
	}
	slices.Sort(listed)
	if n := len(slices.Compact(slices.Clone(listed))); n != len(listed) || n != without || with+n != gitleaksRules {
		t.Errorf("%d rules listed (%d different), summary says %d with and %d without a sample", len(listed), n, with, without)
	}
	// The rest have a sample.
	for _, id := range []string{"aws-access-token", "github-pat", "gitlab-pat", "slack-bot-token", "stripe-access-token",
		"gcp-api-key", "npm-access-token", "openai-api-key", "anthropic-api-key", "generic-api-key"} {
		if slices.Contains(listed, id) {
			t.Errorf("%s is listed as without a sample", id)
		}
	}
	files, err := smallExams(repoCases)
	if err != nil {
		t.Fatal(err)
	}
	short, long := selftestOf(t.TempDir(), files, nil), selftestOf(t.TempDir(), files, nil, "--unsampled")
	summary, _, _ := strings.Cut(long.out, "\n")
	if !selftestSummary.MatchString(summary) || short.out != summary+"\n" || len(long.out) <= len(short.out) {
		t.Errorf("without --unsampled more than the summary is printed, or another one: %q", short.out)
	}
}
