package privguard

import (
	"bytes"
	"context"
	"slices"
	"strings"
)

// What follows serves "privguard compare" and is not part of what
// docs/compatibility.md promises: a later 1.x may change or remove it.

// PinnedRefs is what a first publication of a repository would push, fixed
// once so that two checks judge the same commits.
type PinnedRefs struct {
	head    string
	commits []string // HEAD and the tips of the branches and tags
	tags    []string // the objects the tag refs name
}

// Head is the commit HEAD was.
func (at PinnedRefs) Head() string { return at.head }

// PinRefs reads the refs of the repository dir.
func PinRefs(ctx context.Context, dir string) (PinnedRefs, error) {
	ctx = withNoLazyFetch(ctx)
	var at PinnedRefs
	head, err := gitOut(ctx, dir, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}")
	if err != nil {
		return at, err
	}
	at.head = strings.TrimSpace(string(head))
	branches, err := gitOut(ctx, dir, "for-each-ref", "--format=%(objectname)", "refs/heads")
	if err != nil {
		return at, err
	}
	tags, err := gitOut(ctx, dir, "for-each-ref", "--format=%(objectname)", "refs/tags")
	if err != nil {
		return at, err
	}
	at.commits = append([]string{at.head}, strings.Fields(string(branches))...)
	at.tags = strings.Fields(string(tags))
	for _, id := range at.tags {
		tip, _, err := peel(ctx, dir, id)
		if err != nil {
			return at, err
		}
		at.commits = append(at.commits, tip)
	}
	return at, nil
}

// Verdict is what a check does with a match.
type Verdict int

// The verdicts.
const (
	Refused  Verdict = iota
	Allowed          // an inline marker exempts it
	Reminded         // said, but not refused
)

// Judged is one match and what becomes of it.
type Judged struct {
	Finding
	Verdict Verdict
}

// Leniency is what check-push grants a repository registered as private.
type Leniency struct {
	Private bool     // inline markers count; a new file type is only reminded of
	Reasons []string // the registered reasons of "privguard:allow <id>"
}

// Judge is Check with one finding for every match, before equal ones become
// one, and with the leniency of check-push when it is granted. A file is named
// as it is, not masked: the caller masks what it prints.
func (c PublicationCheck) Judge(ctx context.Context, dir string, at PinnedRefs, grant Leniency) ([]Judged, error) {
	ctx = withNoLazyFetch(ctx)
	sc, err := New(Config{Literals: c.Terms, NoMarkers: !grant.Private, AllowReasons: grant.Reasons,
		Approved: c.Approved, Vault: c.Vault})
	if err != nil {
		return nil, err
	}
	sc.each = true
	out, err := sc.judgeTree(ctx, dir, at.head)
	if err != nil {
		return nil, err
	}
	known, err := typesAt(ctx, dir, at.head)
	if err != nil {
		return nil, err
	}
	history, _, err := sc.checkRevs(ctx, dir, known, at.commits...)
	if err != nil {
		return nil, err
	}
	out = append(out, history...)
	strict := sc.Strict() // check-push honours no marker in a tag
	for _, id := range at.tags {
		_, chain, err := peel(ctx, dir, id)
		if err != nil {
			return nil, err
		}
		for _, t := range chain {
			out = append(out, strict.checkTag(t)...)
		}
	}
	return judged(out, grant), nil
}

// Unregistered is what PushGate, with the registered reasons, would refuse in
// the commits of at only because a gitleaks:allow has no registered reason
// beside it. A file is named as PushGate names it.
func (c PublicationCheck) Unregistered(ctx context.Context, dir string, at PinnedRefs, reasons []string) ([]Finding, error) {
	ctx = withNoLazyFetch(ctx)
	sc, err := New(Config{Literals: c.Terms, AllowReasons: reasons, Approved: c.Approved, Vault: c.Vault})
	if err != nil {
		return nil, err
	}
	sc.needReason = true
	known, err := typesAt(ctx, dir, at.head)
	if err != nil {
		return nil, err
	}
	history, _, err := sc.checkRevs(ctx, dir, known, at.commits...)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, f := range history {
		if f.unregistered {
			f.unregistered, f.Image = false, ApprovedImage{}
			out = append(out, f)
		}
	}
	return out, nil
}

func judged(found []Finding, grant Leniency) []Judged {
	out := make([]Judged, len(found))
	for i, f := range found {
		v := Refused
		switch {
		case f.allowed:
			v = Allowed
		case grant.Private && f.Kind == kindNewType:
			v = Reminded
		}
		f.allowed, f.Image = false, ApprovedImage{}
		out[i] = Judged{Finding: f, Verdict: v}
	}
	return out
}

// RemoteAllowReasons are the reason ids registered in .privguard/allow.yaml as
// a remote has it: in the commits of the history of head that a remote-tracking
// ref reaches and that the other commits build on, or in head itself when a
// remote has it. tracked is false when there is no remote-tracking ref at all.
func RemoteAllowReasons(ctx context.Context, dir, head string) (ids []string, tracked bool, err error) {
	ctx = withNoLazyFetch(ctx)
	remotes, err := gitOut(ctx, dir, "for-each-ref", "--count=1", "refs/remotes")
	if err != nil || len(remotes) == 0 {
		return nil, false, err
	}
	raw, err := gitOut(ctx, dir, "rev-list", "--boundary", head, "--not", "--remotes", "--")
	if err != nil {
		return nil, false, err
	}
	at := []string{head}
	if unpushed := strings.Fields(string(raw)); len(unpushed) > 0 {
		at = nil
		for _, l := range unpushed {
			if id, ok := strings.CutPrefix(l, "-"); ok {
				at = append(at, id)
			}
		}
	}
	for _, id := range at {
		ids = append(ids, allowReasonsAt(ctx, dir, id)...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), true, nil
}

// judgeTree applies the text rules to the files of commit that Check reads.
func (sc *Scanner) judgeTree(ctx context.Context, dir, commit string) ([]Finding, error) {
	blobs, err := listBlobs(ctx, dir, commit)
	if err != nil {
		return nil, err
	}
	var out []Finding
	err = readBlobs(ctx, dir, blobs, func(b blobRef, content []byte, tooBig bool) {
		switch {
		case tooBig:
		case bytes.IndexByte(content[:min(len(content), 8000)], 0) < 0:
			out = append(out, sc.scanText(b.name, b.name, string(content))...)
		case searchedRaw(b.name, content):
			out = append(out, sc.scanAsset(b.name, b.name, content)...)
		}
	})
	return out, err
}

// occurrences is one finding for every match in a line, exempt ones marked; a
// span that two equal rules match counts once. A match is exempt when scanLine
// would exempt it.
func (sc *Scanner) occurrences(path, name string, lineNo int, line string) []Finding {
	type span struct {
		kind string
		s, e int
	}
	seen := map[span]bool{}
	var out []Finding
	add := func(h hit, allowed bool) {
		if at := (span{h.kind, h.s, h.e}); !seen[at] {
			seen[at] = true
			out = append(out, Finding{Rule: h.rule, Kind: h.kind, File: name, Line: lineNo, allowed: allowed})
		}
	}
	m := sc.marks(line)
	var rest []hit
	for _, h := range sc.matches(path, line, true) {
		if m.any() && h.markable {
			add(h, true)
			continue
		}
		rest = append(rest, h)
	}
	merged := mergeHits(slices.Clone(rest))
	for _, h := range rest {
		in := slices.IndexFunc(merged, func(g hit) bool { return g.s <= h.s && h.e <= g.e })
		add(h, sc.passes(line, merged[in], h, m))
	}
	for _, h := range sc.realHits(line) {
		add(h, false)
	}
	return out
}
