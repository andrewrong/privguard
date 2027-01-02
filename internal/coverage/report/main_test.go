package main

import (
	"context"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// covers: A8
func TestCoverageReport(t *testing.T) {
	t.Parallel()
	set, err := coverage.Load(coverage.Files(), coverage.DefaultCatalog())
	if err != nil {
		t.Fatal(err)
	}
	var out, errs strings.Builder
	if code := coverage.Main(context.Background(), coverage.Files(), coverage.RealChecks(), &out, &errs); code != 0 {
		t.Fatalf("exit code %d\n%s%s", code, out.String(), errs.String())
	}
	text := out.String()
	at := 0
	for _, want := range []string{
		"## live（对外只引用这一套）", "### 类型 × 出口", "### 变形", "### 正常内容误拦",
		"## full（词表加指纹库）", "### 类型 × 出口", "### 变形", "### 正常内容误拦",
		"## 总计", "## 没测的格子", "## 已知漏报", "## 和记录不一致的题",
	} {
		i := strings.Index(text[at:], want+"\n")
		if i < 0 {
			t.Fatalf("no %q after byte %d of:\n%s", want, at, text)
		}
		at += i + len(want)
	}
	for _, want := range []string{
		"PR 标题正文和合并前检查两列只考 privguard 的接口，foreman 是否调用、命中后怎么处理由 foreman 自己测。",
		"| 类型 | 提交的文件 | 提交说明 | 分支名 | 推送 | PR 标题正文* | 合并前检查* | 每日复查 |",
		"不适用",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, c := range set.Cases {
		if !c.Normal && strings.Contains(text, string(c.Value)) {
			t.Errorf("the value of case %s is printed", c.ID)
		}
	}
}
