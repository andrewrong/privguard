package coverage_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// covers: A4
func TestNormalContent(t *testing.T) {
	t.Parallel()
	lines := section(t, evaluation(t).text, "编造的正常内容")
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "这是编造样本，不是误拦率") {
		t.Error("the numbers are not said to be of invented samples")
	}
	rows := map[string][]string{}
	for _, l := range lines {
		if cells := strings.Split(strings.Trim(l, "| "), " | "); len(cells) == 4 {
			rows[cells[0]] = cells[1:]
		}
	}
	// The least lines of each kind; for names, the least names.
	for kind, least := range map[string]int{
		"代码": 60, "测试数据": 60, "英文文档": 60, "配置": 60, "提交说明": 60, "中文说明": 100, "分支名和路径": 30,
	} {
		row := rows[kind]
		if row == nil {
			t.Errorf("no row for %s", kind)
			continue
		}
		if n, err := strconv.Atoi(row[0]); err != nil || n < least {
			t.Errorf("%s: %s lines, want %d or more", kind, row[0], least)
		}
		for i, profile := range []string{"live", "full"} {
			// Every line falsely blocked is named.
			named := 0
			for _, l := range lines {
				if strings.HasPrefix(l, "- ["+profile+"] "+kind+" ") {
					named++
				}
			}
			if n, err := strconv.Atoi(row[i+1]); err != nil || n != named {
				t.Errorf("%s with %s: %s lines blocked, %d named", kind, profile, row[i+1], named)
			}
		}
	}
	if differ := section(t, evaluation(t).text, "和记录不一致的题"); !slices.Equal(differ, []string{"无"}) {
		t.Errorf("not as recorded: %q", differ)
	}
}
