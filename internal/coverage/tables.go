package coverage

import (
	"fmt"
	"slices"
	"strings"
)

// of are the results of one setting.
func (r Results) of(profile string) Results {
	var out Results
	for _, i := range r.Items {
		if i.Profile == profile {
			out.Items = append(out.Items, i)
		}
	}
	return out
}

// count says how many of the items that keep accepts were blocked, masked and
// missed; "" when there is none.
func (r Results) count(keep func(Item) bool) string {
	n := map[Outcome]int{}
	all, errs := 0, 0
	for _, i := range r.Items {
		if i.Normal || !keep(i) {
			continue
		}
		all++
		n[i.Got]++
		if i.Err != "" {
			errs++
		}
	}
	if all == 0 {
		return ""
	}
	text := fmt.Sprintf("拦%d 码%d 漏%d", n[Blocked], n[Masked], n[Miss])
	if errs > 0 {
		text += fmt.Sprintf(" 错%d", errs)
	}
	return text
}

// heading writes the head of a table of rows by way out.
func heading(b *strings.Builder, cat Catalog, first string) {
	b.WriteString("| " + first + " |")
	for _, e := range cat.Exits {
		star := ""
		if e.ID == ExitPR || e.ID == ExitGate {
			star = "*"
		}
		b.WriteString(" " + e.Title + star + " |")
	}
	b.WriteString("\n|" + strings.Repeat(" --- |", len(cat.Exits)+1) + "\n")
}

// writeProfile writes the tables of one setting.
func writeProfile(b *strings.Builder, cat Catalog, r Results, profile string) {
	note := "词表加指纹库"
	if profile == Live {
		note = "对外只引用这一套"
	}
	fmt.Fprintf(b, "\n## %s（%s）\n\n### 类型 × 出口\n\n", profile, note)
	writeTypes(b, cat, r)
	b.WriteString("\n### 变形\n\n")
	writeVariants(b, cat, r)
	b.WriteString("\n### 正常内容误拦\n\n")
	writeNormal(b, cat, r)
}

func writeTypes(b *strings.Builder, cat Catalog, r Results) {
	heading(b, cat, "类型")
	for _, t := range cat.Types {
		b.WriteString("| " + t.Title + " |")
		for _, e := range cat.Exits {
			cell := r.count(func(i Item) bool { return i.Type == t.ID && i.Exit == e.ID })
			switch {
			case cat.Untested[t.ID] != "":
				cell = "没测"
			case cat.NotApplicable[Cell{t.ID, e.ID}] != "":
				cell = "不适用"
			case cell == "":
				cell = "没测"
			}
			b.WriteString(" " + cell + " |")
		}
		b.WriteString("\n")
	}
	var reasons []string
	for c, why := range cat.NotApplicable {
		reasons = append(reasons, fmt.Sprintf("- 不适用：%s × %s：%s\n", title(cat.Types, c.Type), title(cat.Exits, c.Exit), why))
	}
	for id, why := range cat.Untested {
		reasons = append(reasons, fmt.Sprintf("- %s整行没测：%s\n", title(cat.Types, id), why))
	}
	slices.Sort(reasons)
	b.WriteString("\n" + strings.Join(reasons, ""))
}

func writeVariants(b *strings.Builder, cat Catalog, r Results) {
	heading(b, cat, "变形")
	for _, v := range cat.Variants {
		b.WriteString("| " + v.Title + " |")
		for _, e := range cat.Exits {
			cell := r.count(func(i Item) bool { return i.Variant == v.ID && i.Exit == e.ID })
			if cell == "" {
				cell = "没测"
			}
			b.WriteString(" " + cell + " |")
		}
		b.WriteString("\n")
	}
}

// writeNormal counts, by way out, the normal cases that did not pass as they
// are, and names them.
func writeNormal(b *strings.Builder, cat Catalog, r Results) {
	heading(b, cat, "误拦/题数")
	var wrong []string
	b.WriteString("| 正常内容 |")
	for _, e := range cat.Exits {
		all, hit := 0, 0
		for _, i := range r.Items {
			if !i.Normal || i.Exit != e.ID {
				continue
			}
			all++
			if i.Got != Passed && i.Err == "" {
				hit++
				wrong = append(wrong, "- 误拦："+i.line(cat)+"\n")
			}
		}
		if all == 0 {
			b.WriteString(" 没测 |")
		} else {
			fmt.Fprintf(b, " %d/%d |", hit, all)
		}
	}
	b.WriteString("\n")
	if len(wrong) > 0 {
		b.WriteString("\n" + strings.Join(wrong, ""))
	}
}
