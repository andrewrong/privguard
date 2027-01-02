package coverage_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// report is what is written for the cases in fsys with the catalog cat.
func report(t *testing.T, cat coverage.Catalog, cases ...string) string {
	t.Helper()
	set, err := coverage.Load(files(cases...), cat)
	if err != nil {
		t.Fatal(err)
	}
	results, err := set.Run(context.Background(), coverage.RealChecks())
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := coverage.Write(&b, cat, results); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// section is the lines of the report under the heading title.
func section(t *testing.T, text, title string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(text, "## "+title+"\n")
	if !ok {
		t.Fatalf("no section %q in:\n%s", title, text)
	}
	rest, _, _ = strings.Cut(rest, "\n## ")
	return strings.Split(strings.TrimSpace(rest), "\n")
}

// covers: A2
func TestCoverageUntestedCells(t *testing.T) {
	t.Parallel()
	word := oneCase("word", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file", "blocked")
	cat := coverage.DefaultCatalog()
	untested := section(t, report(t, cat, word), "没测的格子")
	for cell, want := range map[string]bool{
		"- 联系方式 × 提交说明": true, "- 密钥 × 提交的文件": true, "- 联系方式 × 提交的文件": false,
		"- IPv6 × 分支名": false, // does not apply
	} {
		if slices.Contains(untested, cell) != want {
			t.Errorf("%q listed: want %v", cell, want)
		}
	}
	cat.Types = append(cat.Types, coverage.Name{ID: "new-type", Title: "新类型"})
	cat.Exits = append(cat.Exits, coverage.Name{ID: "new-exit", Title: "新出口"})
	untested = section(t, report(t, cat, word), "没测的格子")
	for _, cell := range []string{"- 新类型 × 提交的文件", "- 联系方式 × 新出口", "- 新类型 × 新出口"} {
		if !slices.Contains(untested, cell) {
			t.Errorf("%q is not listed", cell)
		}
	}
}
