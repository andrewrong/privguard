package coverage

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// Write prints the results as Markdown. It writes ids and names of the
// catalog only, nothing of the text of a case.
func Write(w io.Writer, cat Catalog, r Results) error {
	var b strings.Builder
	b.WriteString("# 覆盖评测\n")
	b.WriteString("\n通过：记录为拦下或打码且没有漏。漏的题数里包括已知漏报。\n")
	b.WriteString("\n\\* PR 标题正文和合并前检查两列只考 privguard 的接口，foreman 是否调用、命中后怎么处理由 foreman 自己测。\n")
	for _, p := range profiles {
		writeProfile(&b, cat, r.of(p), p)
	}
	writeSamples(&b, r)
	writeTotals(&b, r)
	writeUntested(&b, cat, r)
	writeKnown(&b, cat, r)
	writeDiffering(&b, cat, r)
	_, err := io.WriteString(w, b.String())
	return err
}

// list writes a section with one line each, and says so when there is none.
func list(b *strings.Builder, title string, lines []string) {
	fmt.Fprintf(b, "\n## %s\n\n", title)
	if len(lines) == 0 {
		b.WriteString("无\n")
	}
	for _, l := range lines {
		b.WriteString("- " + l + "\n")
	}
}

// tested reports whether a case went through the cell.
func (r Results) tested(c Cell) bool {
	return slices.ContainsFunc(r.Items, func(i Item) bool { return !i.Normal && i.Type == c.Type && i.Exit == c.Exit })
}

func writeUntested(b *strings.Builder, cat Catalog, r Results) {
	var lines []string
	for _, t := range cat.Types {
		for _, e := range cat.Exits {
			if c := (Cell{t.ID, e.ID}); cat.NotApplicable[c] == "" && !r.tested(c) {
				lines = append(lines, t.Title+" × "+e.Title)
			}
		}
	}
	list(b, "没测的格子", lines)
}

// profiles are the settings in the order they are reported.
var profiles = []string{Live, Full}

func writeTotals(b *strings.Builder, r Results) {
	var lines []string
	for _, p := range profiles {
		n := map[standing]int{}
		for _, i := range r.Items {
			if i.Profile == p {
				n[i.standing()]++
			}
		}
		lines = append(lines, fmt.Sprintf("%s：通过 %d，已知漏报 %d，已改善 %d，漏 %d，没跑成 %d",
			p, n[passed], n[known], n[improved], n[failed], n[notRun]))
	}
	list(b, "总计", lines)
}

// title is the name of id in names.
func title(names []Name, id string) string {
	for _, n := range names {
		if n.ID == id {
			return n.Title
		}
	}
	return id
}

// line names the case and the way out of an item.
func (i Item) line(cat Catalog) string {
	kind := title(cat.Types, i.Type)
	return fmt.Sprintf("[%s] %s（%s）× %s", i.Profile, i.ID, kind, title(cat.Exits, i.Exit))
}

// inOrder are the items, those of live first.
func (r Results) inOrder() []Item {
	out := slices.Clone(r.Items)
	slices.SortStableFunc(out, func(a, b Item) int {
		return slices.Index(profiles, a.Profile) - slices.Index(profiles, b.Profile)
	})
	return out
}

func writeKnown(b *strings.Builder, cat Catalog, r Results) {
	var lines []string
	for _, i := range r.inOrder() {
		if i.standing() == known {
			lines = append(lines, i.line(cat))
		}
	}
	list(b, "已知漏报", lines)
}

// writeDiffering lists what is not as recorded, and what did not run.
func writeDiffering(b *strings.Builder, cat Catalog, r Results) {
	var lines []string
	for _, i := range r.inOrder() {
		how := ""
		switch s := i.standing(); {
		case s == notRun:
			lines = append(lines, i.line(cat)+"：没跑成："+i.Err)
			continue
		case s == failed:
			how = "现在漏了"
		case s == improved:
			how = "已改善"
		case s == passed && string(i.Want) != string(i.Got):
			how = "结果变了"
		default:
			continue
		}
		lines = append(lines, fmt.Sprintf("%s：%s，记录 %s，实际 %s", i.line(cat), how, i.Want, i.Got))
	}
	for _, s := range r.Samples {
		name := fmt.Sprintf("[%s] %s %s", s.Profile, title(sampleKinds, s.Kind), s.Kind)
		switch {
		case s.Err != "":
			lines = append(lines, name+"：没跑成："+s.Err)
		case !slices.Equal(s.Blocked, s.Recorded):
			lines = append(lines, fmt.Sprintf("%s：误拦的行变了，记录 %v，实际 %v", name, s.Recorded, s.Blocked))
		}
	}
	list(b, "和记录不一致的题", lines)
}
