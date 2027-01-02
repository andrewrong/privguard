package coverage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/exam"
)

// Sample is a piece of invented everyday content, which holds nothing private:
// every line of it that is refused is a false block.
type Sample struct {
	Kind string `yaml:"kind"`
	// File is the name of the file of a kind that is the content of one.
	File  string     `yaml:"file"`
	Lines []exam.Str `yaml:"lines"` // of the kinds branch and path, one name each
	// Blocked are the numbers, from 1, of the lines recorded as blocked.
	Blocked []int `yaml:"blocked"`
}

// The kinds of samples that are not the content of one file.
const (
	kindCommit = "commit"
	kindBranch = "branch"
	kindPath   = "path"
)

// sampleKinds are the kinds in the order of the report. Kinds of one title are
// counted together.
var sampleKinds = []Name{
	{"code", "代码"}, {"testdata", "测试数据"}, {"doc-en", "英文文档"}, {"config", "配置"},
	{kindCommit, "提交说明"}, {"doc-zh", "中文说明"}, {kindBranch, "分支名和路径"}, {kindPath, "分支名和路径"},
}

// Sampled is what one setting did with one sample.
type Sampled struct {
	Kind, Profile     string
	Lines             int    // those that are not empty
	Blocked, Recorded []int  // numbers of lines, from 1
	Err               string // why it did not run
}

// loadSamples reads normal/*.yaml of fsys, one sample each.
func loadSamples(fsys fs.FS) ([]Sample, error) {
	names, err := fs.Glob(fsys, "normal/*.yaml")
	if err != nil {
		return nil, err
	}
	var out []Sample
	for _, name := range names {
		var s Sample
		if err := decode(fsys, name, &s); err != nil {
			return nil, err
		}
		inFile := s.Kind != kindCommit && s.Kind != kindBranch && s.Kind != kindPath
		switch {
		case !listed(sampleKinds, s.Kind) || slices.ContainsFunc(out, func(o Sample) bool { return o.Kind == s.Kind }):
			return nil, fmt.Errorf("%s: its kind is not in the list or is there twice", name)
		case len(s.Lines) == 0 || inFile == (s.File == ""):
			return nil, fmt.Errorf("%s: it needs lines, and a file name if and only if it is a file", name)
		case s.Kind == kindBranch && slices.ContainsFunc(s.Lines, func(l exam.Str) bool { return !refName(string(l)) }):
			return nil, fmt.Errorf("%s: a line cannot be a branch name", name)
		}
		out = append(out, s)
	}
	return out, nil
}

func (s Sample) lines() []string {
	out := make([]string, len(s.Lines))
	for i, l := range s.Lines {
		out[i] = string(l)
	}
	return out
}

// runSample puts one sample through the way out its kind takes.
func (s Set) runSample(ctx context.Context, e env, p profile, sample Sample) Sampled {
	out := Sampled{Kind: sample.Kind, Profile: p.name, Recorded: sample.Blocked}
	for _, l := range sample.Lines {
		if l != "" {
			out.Lines++
		}
	}
	blocked, err := blockedLines(ctx, e, p, sample)
	if err != nil {
		out.Err = s.scrub(err.Error())
		return out
	}
	slices.Sort(blocked)
	out.Blocked = slices.Compact(blocked)
	return out
}

// blockedLines are the numbers of the lines of the sample that are refused.
func blockedLines(ctx context.Context, e env, p profile, sample Sample) ([]int, error) {
	if sample.Kind == kindBranch {
		return blockedBranches(ctx, e, p, sample.lines())
	}
	sc, err := p.scanner()
	if err != nil {
		return nil, err
	}
	var out []int
	// Rules about files as such say nothing of the content or of a name.
	private := func(f privguard.Finding) bool { return f.Rule != privguard.RuleFiles }
	switch sample.Kind {
	case kindPath:
		// A name is judged by the text rules, as a push and a scan do it.
		for i, name := range sample.lines() {
			if len(sc.ScanText("path", name)) > 0 {
				out = append(out, i+1)
			}
		}
		return out, nil
	}
	text := strings.Join(sample.lines(), "\n")
	var found []privguard.Finding
	if sample.Kind == kindCommit {
		found = e.checks.Message(sc, commitOf(text))
	} else {
		found = e.checks.File(sc, sample.File, []byte(text+"\n"))
	}
	found = slices.DeleteFunc(found, func(f privguard.Finding) bool { return !private(f) })
	if err := located(found); err != nil {
		return nil, err
	}
	for _, f := range found {
		out = append(out, f.Line)
	}
	return out, nil
}

// blockedBranches pushes one commit under a branch of each name.
func blockedBranches(ctx context.Context, e env, p profile, names []string) ([]int, error) {
	r, err := makeRepo(ctx, e.root, nil)
	if err != nil {
		return nil, err
	}
	var refs []privguard.PushRef
	for i, name := range names {
		refs = append(refs, pushRef(r.head, "refs/heads/"+caseDir(i)+name))
	}
	found, err := refusal(e.checks.Branch(ctx, p.pushCheck(), r.dir, refs))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, f := range found {
		i, err := caseOf(f.File, "ref refs/heads/", len(names))
		if err != nil {
			return nil, errors.New("a finding is about no name")
		}
		out = append(out, i+1)
	}
	return out, nil
}

// writeSamples counts the lines of the samples and those falsely blocked, and
// names these.
func writeSamples(b *strings.Builder, r Results) {
	if len(r.Samples) == 0 {
		return
	}
	b.WriteString("\n## 编造的正常内容\n\n这是编造样本，不是误拦率。\n\n| 种类 | 行数 |")
	for _, p := range profiles {
		b.WriteString(" " + p + " 误拦行数 |")
	}
	b.WriteString("\n|" + strings.Repeat(" --- |", len(profiles)+2) + "\n")
	var wrong []string
	done := map[string]bool{}
	for _, kind := range sampleKinds {
		if done[kind.Title] {
			continue
		}
		done[kind.Title] = true
		lines, blocked := 0, map[string]int{}
		for _, s := range r.Samples {
			if title(sampleKinds, s.Kind) != kind.Title {
				continue
			}
			if s.Profile == profiles[0] {
				lines += s.Lines
			}
			blocked[s.Profile] += len(s.Blocked)
			for _, n := range s.Blocked {
				wrong = append(wrong, fmt.Sprintf("- [%s] %s %s 第 %d 行\n", s.Profile, kind.Title, s.Kind, n))
			}
		}
		if lines == 0 {
			continue
		}
		fmt.Fprintf(b, "| %s | %d |", kind.Title, lines)
		for _, p := range profiles {
			fmt.Fprintf(b, " %d |", blocked[p])
		}
		b.WriteString("\n")
	}
	if len(wrong) > 0 {
		slices.Sort(wrong)
		b.WriteString("\n" + strings.Join(wrong, ""))
	}
}
