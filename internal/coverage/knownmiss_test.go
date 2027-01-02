package coverage_test

import (
	"slices"
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// covers: A3
func TestCoverageKnownMiss(t *testing.T) {
	t.Parallel()
	text := report(t, coverage.DefaultCatalog(),
		oneCase("caught", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file", "blocked"),
		oneCase("unseen", "person", `["Mr Qzv"]`, `["Qzv"]`, "file", "known_miss"),
		oneCase("better", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "message", "known_miss"))
	want := "通过 1，已知漏报 1，已改善 1，漏 0，没跑成 0"
	if totals := section(t, text, "总计"); !slices.Contains(totals, "- live："+want) || !slices.Contains(totals, "- full："+want) {
		t.Errorf("totals: %q", totals)
	}
	known := section(t, text, "已知漏报")
	if !slices.Equal(known, []string{"- [live] unseen（人名和称谓）× 提交的文件", "- [full] unseen（人名和称谓）× 提交的文件"}) {
		t.Errorf("known misses: %q", known)
	}
	differ := section(t, text, "和记录不一致的题")
	if !slices.Contains(differ, "- [live] better（联系方式）× 提交说明：已改善，记录 known_miss，实际 blocked") {
		t.Errorf("differences: %q", differ)
	}
}
