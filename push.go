package privguard

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
)

// PushRef is one line of the git pre-push protocol.
type PushRef struct{ LocalRef, LocalID, RemoteRef, RemoteID string }

// deletion reports that the push removes the remote ref: the local id is zero.
func (r PushRef) deletion() bool { return strings.Trim(r.LocalID, "0") == "" }

func objectID(id string) bool {
	return (len(id) == 40 || len(id) == 64) && strings.Trim(id, "0123456789abcdef") == ""
}

// ParsePushRefs reads the standard input of a pre-push hook: one
// "<local ref> <local id> <remote ref> <remote id>" line per ref. Its errors
// name the line number only.
func ParsePushRefs(in io.Reader) ([]PushRef, error) {
	var out []PushRef
	lines := bufio.NewScanner(in)
	for n := 1; lines.Scan(); n++ {
		f := strings.Fields(lines.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) != 4 || !objectID(f[1]) || !objectID(f[3]) {
			return nil, fmt.Errorf("privguard: pre-push input line %d is not \"<ref> <id> <ref> <id>\"", n)
		}
		out = append(out, PushRef{f[0], f[1], f[2], f[3]})
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("privguard: read pre-push input: %w", err)
	}
	return out, nil
}

// PushCheck judges what a "git push" is about to publish: every commit the
// pushed refs reach and no remote-tracking ref has (content, file names and
// metadata, merge resolutions included), the annotated tags and the ref names.
type PushCheck struct {
	// Terms is the owner's words list.
	Terms []string
	zones *zoneNames // see Config.zones
	// NoMarkers ignores inline allow markers (a public repository). Otherwise
	// markers count, with the reasons registered in .privguard/allow.yaml as a
	// remote already has it.
	NoMarkers bool
	Approved  []ApprovedImage
	// Types are extra file types (".csv", or a base name) this repository may
	// add; forbidden types stay forbidden.
	Types []string
	// WarnNewTypes turns "file-type-not-allowed" (only that kind) from a
	// finding into a reminder sent to Warn, for a repository that outsiders
	// cannot see. Off, a new file type is refused.
	WarnNewTypes bool
	// Vault finds real values (see LoadVault); nil finds none.
	Vault ValueFinder
	// GitDir names the repository as GIT_DIR does (a relative one starts at
	// the directory given to Check); empty: the repository around that
	// directory. A hook passes the GIT_DIR git gave it.
	GitDir string
	// Warn receives the advisory findings, the reminder of precise amounts in
	// test data, that of fake data that does not match its manifest and that
	// of new file types (see WarnNewTypes), each as one text (no values).
	Warn func(string)
	// Reminded receives, for each sort of reminder that does not refuse, its
	// kind and the number of places it is about.
	Reminded func(kind string, places int)
	// NoLazyFetch keeps git from fetching an object that a partial clone lacks:
	// the check then reads only what is on this machine, or fails.
	NoLazyFetch bool
}

// The kinds of reminder that are not kinds of a Finding, see Reminded.
const (
	remindPrecise = "precise-amount"
	remindFake    = "stale-fake-data"
)

// Check returns *Refusal when something matched and another error when the
// check could not be done; in both cases nothing may be pushed.
func (c PushCheck) Check(ctx context.Context, dir string, refs []PushRef) error {
	ctx = withGitDir(ctx, c.GitDir)
	if c.NoLazyFetch {
		ctx = withNoLazyFetch(ctx)
	}
	var pushed []PushRef
	for _, r := range refs {
		if !r.deletion() {
			pushed = append(pushed, r)
		}
	}
	if len(pushed) == 0 {
		return nil
	}
	zones := cmp.Or(c.zones, newZoneNames())
	names, err := New(Config{Literals: c.Terms, NoMarkers: true, Vault: c.Vault, zones: zones})
	if err != nil {
		return err
	}
	var found []Finding
	var tips []string
	var tags []tagObject
	for _, r := range pushed {
		tip, chain, err := peel(ctx, dir, r.LocalID)
		if err != nil {
			return err
		}
		tips = append(tips, tip)
		tags = append(tags, chain...)
		for _, f := range names.ScanText("ref "+names.Redact(r.RemoteRef), r.RemoteRef) {
			f.Kind, f.Line = "ref-"+f.Kind, 0
			found = append(found, f)
		}
	}
	revs := append(append([]string(nil), tips...), "--not", "--remotes")
	published, known, err := publishedState(ctx, dir, tips, revs)
	if err != nil {
		return err
	}
	for _, t := range c.Types {
		if strings.HasPrefix(t, ".") {
			t = strings.ToLower(t) // extensions match in lower case, base names as written
		}
		known[t] = true
	}
	cfg := Config{Literals: c.Terms, NoMarkers: c.NoMarkers, Approved: c.Approved, Vault: c.Vault, zones: zones}
	if !c.NoMarkers {
		for _, id := range published {
			cfg.AllowReasons = append(cfg.AllowReasons, allowReasonsAt(ctx, dir, id)...)
		}
	}
	sc, err := New(cfg)
	if err != nil {
		return err
	}
	commits, said, err := sc.checkRevs(ctx, dir, known, revs...)
	if err != nil {
		return err
	}
	var newTypes []string
	if c.WarnNewTypes {
		commits, newTypes = splitNewTypes(commits)
	}
	found = append(found, commits...)
	for _, t := range tags {
		found = append(found, names.checkTag(t)...)
	}
	c.remind(ctx, dir, tips, names, said, newTypes)
	if len(found) > 0 {
		return &Refusal{Findings: found}
	}
	return nil
}

// remind sends the reminders about what is pushed to Warn and their numbers to
// Reminded.
func (c PushCheck) remind(ctx context.Context, dir string, tips []string, names *Scanner, said notes, newTypes []string) {
	var advice []string
	for _, f := range said.advice {
		advice = append(advice, f.String())
	}
	c.tell(genericKind, advice, AdviceText(said.advice))
	c.tell(remindPrecise, said.precise, preciseText(said.precise))
	c.tell(kindNewType, newTypes, newTypesText(newTypes))
	if c.Warn == nil && c.Reminded == nil {
		return
	}
	stale, err := names.pushedFakes(ctx, dir, tips)
	if err != nil {
		if c.Warn != nil {
			c.Warn(fmt.Sprintf("privguard: reminder of fake data not checked: %v", err))
		}
		return
	}
	c.tell(remindFake, stale, staleText(stale))
}

// tell is one sort of reminder, about the places at; none says nothing.
func (c PushCheck) tell(kind string, at []string, text string) {
	if len(at) == 0 {
		return
	}
	if c.Warn != nil {
		c.Warn(text)
	}
	if c.Reminded != nil {
		c.Reminded(kind, len(slices.Compact(slices.Sorted(slices.Values(at)))))
	}
}

// splitNewTypes takes the findings of a new file type out of the findings of
// commits, returning the names of their files (masked, without the commit).
func splitNewTypes(found []Finding) (rest []Finding, names []string) {
	for _, f := range found {
		if f.Kind != kindNewType {
			rest = append(rest, f)
			continue
		}
		names = append(names, f.File[:strings.LastIndexByte(f.File, '@')])
	}
	return rest, names
}

// newTypesText is the reminder of the files of a new type.
func newTypesText(names []string) string {
	return reminderText("privguard reminder (not blocking): "+kindNewType+" in a private repository", names)
}

// publishedState is what a remote already has next to the new commits: the
// commits they build on, and the file types tracked there. Only a repository
// with no remote-tracking ref at all (a first publication) takes the types of
// the pushed tips.
func publishedState(ctx context.Context, dir string, tips, revs []string) ([]string, map[string]bool, error) {
	raw, err := gitOut(ctx, dir, append(append([]string{"rev-list", "--boundary"}, revs...), "--")...)
	if err != nil {
		return nil, nil, err
	}
	var boundary []string
	for _, l := range strings.Fields(string(raw)) {
		if id, ok := strings.CutPrefix(l, "-"); ok {
			boundary = append(boundary, id)
		}
	}
	remotes, err := gitOut(ctx, dir, "for-each-ref", "--count=1", "refs/remotes")
	if err != nil {
		return nil, nil, err
	}
	at := boundary
	if len(remotes) == 0 {
		at = tips
	}
	known := map[string]bool{}
	for _, id := range at {
		types, err := typesAt(ctx, dir, id)
		if err != nil {
			return nil, nil, err
		}
		for t := range types {
			known[t] = true
		}
	}
	return boundary, known, nil
}

// tagObject is one annotated tag: its name and tagger, its other headers and
// its message.
type tagObject struct {
	name, tagger, email string
	headers, message    signedText
}

// peel follows annotated tags from id to the commit they name, returning the
// tags passed. A ref to anything else (a tree, a blob) cannot be checked.
func peel(ctx context.Context, dir, id string) (string, []tagObject, error) {
	var chain []tagObject
	for {
		kind, err := gitOut(ctx, dir, "cat-file", "-t", id)
		if err != nil {
			return "", nil, err
		}
		switch k := strings.TrimSpace(string(kind)); k {
		case "commit":
			return id, chain, nil
		case "tag":
			raw, err := gitOut(ctx, dir, "cat-file", "tag", id)
			if err != nil {
				return "", nil, err
			}
			var t tagObject
			id, t = parseTag(string(raw))
			chain = append(chain, t)
		default:
			return "", nil, fmt.Errorf("privguard: a pushed ref names a %s, which cannot be checked; push commits or tags of commits", path.Base(k))
		}
	}
}

// parseTag reads a tag object: the id it names and the tag's own text.
func parseTag(raw string) (target string, t tagObject) {
	headers, lines, body, ok := splitObject(raw)
	if !ok { // judged as a whole
		return "", tagObject{message: signedText{text: raw}}
	}
	judged := newHeaderText(lines)
	seen := map[string]bool{}
	for _, h := range headers {
		first := !seen[h.key]
		seen[h.key] = true
		value := h.single()
		switch {
		case h.key == "object" && first && objectID(value):
			target = value
		case h.key == "type" && slices.Contains([]string{"commit", "tag", "tree", "blob"}, value):
		case h.key == "tag" && first && value != "":
			t.name = value
		case h.key == "tagger" && first:
			name, email, after, ok := identity(value)
			if !ok {
				judged.add(h)
				continue
			}
			t.tagger, t.email, judged.text[h.line] = name, email, after
		default:
			judged.add(h)
		}
	}
	t.headers = judged.joined()
	text, signature := splitSignature(strings.Split(strings.TrimRight(body, "\n"), "\n"))
	t.message = signedText{strings.Join(text, "\n"), strings.Join(signature, "\n")}
	return target, t
}

// checkTag applies P4 and the text rules to an annotated tag.
func (sc *Scanner) checkTag(t tagObject) []Finding {
	id := "tag:" + sc.Redact(t.name)
	out := sc.checkAddress(id, "tagger-email", t.email)
	for _, f := range sc.scanObject(id, t.name+"\n"+t.tagger) {
		f.Kind, f.Rule, f.Line = "name-"+f.Kind, RuleCommit, 0
		out = append(out, f)
	}
	out = append(out, sc.scanSigned(id+" header", t.headers)...)
	return append(out, sc.scanSigned(id+" message", t.message)...)
}
