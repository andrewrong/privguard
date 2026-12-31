package privguard

import (
	"context"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// notes is what a scan says without refusing.
type notes struct {
	advice  []Finding
	precise []string // "file:line" of precise amounts in test data
}

// scanCommit applies the text rules to the lines commit id adds, P3 to the
// files it adds or changes and the text rules to their names. For a merge only
// what differs from every parent counts: what a parent holds was judged with
// that parent's history. Findings are named path@<short id>, the path redacted.
func (sc *Scanner) scanCommit(ctx context.Context, dir, id string, parents []string, known map[string]bool) ([]Finding, notes, error) {
	short := shortID(id)
	names, err := changedNames(ctx, dir, id, parents)
	if err != nil {
		return nil, notes{}, err
	}
	// P3 first: a file refused as too large or binary is not read line by line
	// (it is refused anyway, and a huge line is slow to match). Nor is a binary
	// asset: it is not text, and its raw bytes are searched instead.
	var out []Finding
	skip := map[string]bool{}
	for _, name := range names {
		blob, err := gitOut(ctx, dir, "cat-file", "blob", id+":"+name)
		if err != nil {
			return nil, notes{}, err
		}
		found := sc.checkFiles(name, blob, known)
		skip[name] = skipsText(strings.ToLower(path.Ext(name)), blob, found)
		at := sc.Redact(name) + "@" + short
		for _, f := range sc.ScanText(at, name) {
			f.Kind, f.Line = "path-"+f.Kind, 0
			out = append(out, f)
		}
		for _, f := range found {
			f.File = at
			out = append(out, f)
		}
		if searchedRaw(name, blob) { // the whole file: it has no added lines
			out = append(out, sc.scanAsset(name, at, blob)...)
		}
	}
	added, err := newLines(ctx, dir, id, parents)
	if err != nil {
		return nil, notes{}, err
	}
	var said notes
	for _, a := range added {
		if skip[a.file] {
			continue
		}
		at := sc.Redact(a.file) + "@" + short
		out = append(out, sc.within(a.onCurl).scanLine(a.file, at, a.line, a.text)...)
		for _, adv := range sc.within(a.onCurl).Advise(a.file, a.text) {
			adv.File, adv.Line = at, a.line
			said.advice = append(said.advice, adv)
		}
		if p := sc.preciseAt(a.file, a.line, a.text); p != "" {
			said.precise = append(said.precise, p)
		}
	}
	return out, said, nil
}

func shortID(id string) string { return id[:min(len(id), 8)] }

// changedNames lists the files of commit id that differ from every parent.
// Submodule links are not files; a type change (file to symlink) is a change.
func changedNames(ctx context.Context, dir, id string, parents []string) ([]string, error) {
	return differingNames(ctx, dir, id, parents, "AMT")
}

// differingNames is changedNames for the kinds of change filter names, as
// --diff-filter of git does.
func differingNames(ctx context.Context, dir, id string, parents []string, filter string) ([]string, error) {
	var out []string
	for i, parent := range parents {
		raw, err := gitOut(ctx, dir, "-c", "core.quotepath=off", "diff", "--raw", "-z",
			"--diff-filter="+filter, "--no-relative", "--no-renames", "--ignore-submodules=all", parent, id, "--")
		if err != nil {
			return nil, err
		}
		names := rawNames(string(raw))
		if i == 0 {
			out = names
			continue
		}
		out = common(out, names)
	}
	return out, nil
}

// gitlinkMode is the mode of a submodule link: a commit id, no file.
const gitlinkMode = "160000"

// rawNames are the names of "diff --raw -z" output, ":<old mode> <new mode> ..."
// and the name for each, without those that are a submodule link now.
// --ignore-submodules does not leave out a file that became one.
func rawNames(raw string) []string {
	fields := strings.Split(raw, "\x00")
	var out []string
	for i := 0; i+1 < len(fields); i += 2 {
		if meta := strings.Fields(fields[i]); len(meta) < 2 || meta[1] != gitlinkMode {
			out = append(out, fields[i+1])
		}
	}
	return out
}

// newLines lists the lines of commit id that no parent has.
func newLines(ctx context.Context, dir, id string, parents []string) ([]addedLine, error) {
	var out []addedLine
	for i, parent := range parents {
		added, err := addedLines(ctx, dir, parent, id)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			out = added
			continue
		}
		out = commonLines(out, added)
	}
	return out, nil
}

// commonLines keeps the lines of a that b adds too. What is read of the lines
// before one is left out: it must not decide whether the line is new.
func commonLines(a, b []addedLine) []addedLine {
	in := make(map[addedLine]bool, len(b))
	for _, l := range b {
		l.onCurl = false
		in[l] = true
	}
	var out []addedLine
	for _, l := range a {
		key := l
		key.onCurl = false
		if in[key] {
			out = append(out, l)
		}
	}
	return out
}

// common keeps the elements of a that are in b, in the order of a.
func common[T comparable](a, b []T) []T {
	in := make(map[T]bool, len(b))
	for _, v := range b {
		in[v] = true
	}
	var out []T
	for _, v := range a {
		if in[v] {
			out = append(out, v)
		}
	}
	return out
}

type addedLine struct {
	file string
	line int
	text string
	// onCurl: the line goes on a curl command (see gitleaks.GoesOnCurl).
	onCurl bool
}

// diffContext is how many lines before an added one are shown: enough to see
// the command a continued line belongs to.
const diffContext = 32

var hunkRE = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// addedLines lists the lines added between base and head, with their line
// number in head. A removed line is never scanned: the gate is about what the
// push publishes. --text: a .gitattributes entry cannot hide a file's lines.
// --no-relative: diff.relative cannot leave out what is outside dir.
func addedLines(ctx context.Context, dir, base, head string) ([]addedLine, error) {
	raw, err := gitOut(ctx, dir, "-c", "core.quotepath=off", "-c", "diff.suppressBlankEmpty=false",
		"diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-relative",
		"--no-renames", "--text", "--ignore-submodules=all", "--unified="+strconv.Itoa(diffContext), "--src-prefix=a/", "--dst-prefix=b/", base, head, "--")
	if err != nil {
		return nil, err
	}
	var out []addedLine
	var file string
	inHunk, onCurl, link := false, false, false
	next := 0
	for _, l := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(l, "diff --git "):
			inHunk, file, link = false, "", false
		case !inHunk && l == "new file mode "+gitlinkMode:
			link = true // its one line names a commit, not text of a file
		case !inHunk && strings.HasPrefix(l, "+++ "):
			file = strings.TrimPrefix(diffName(strings.TrimPrefix(l, "+++ ")), "b/")
			if link || strings.HasPrefix(l, "+++ /dev/null") {
				file = ""
			}
		case hunkRE.MatchString(l):
			n, _ := strconv.Atoi(hunkRE.FindStringSubmatch(l)[1])
			inHunk, next, onCurl = true, n, false
		case inHunk && strings.HasPrefix(l, "+"):
			if file != "" {
				out = append(out, addedLine{file: file, line: next, text: l[1:], onCurl: onCurl})
			}
			onCurl = gitleaks.GoesOnCurl(l[1:], onCurl)
			next++
		case inHunk && strings.HasPrefix(l, " "):
			onCurl = gitleaks.GoesOnCurl(l[1:], onCurl)
			next++
		}
	}
	return out, nil
}
