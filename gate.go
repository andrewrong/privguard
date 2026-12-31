package privguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Refusal is the error of a gate that found something: the push must not
// happen. It carries findings only (file, line, rule, kind), never the matched
// text, so it is safe to log, store and show to the author.
type Refusal struct{ Findings []Finding }

func (r *Refusal) Error() string {
	text := fmt.Sprintf("privguard: push refused, %d finding(s)", len(r.Findings))
	return strings.Join(append([]string{text}, r.unregisteredNote()...), "\n")
}

// unregisteredNote says where a gitleaks:allow was not counted for want of a
// registered reason, and how to register one; nothing when nowhere. Its lines
// are not finding lines of a report (see ParseReport).
func (r *Refusal) unregisteredNote() []string {
	var at []string
	for _, f := range r.Findings {
		if !f.unregistered {
			continue
		}
		where := f.File
		if f.Line > 0 {
			where += ":" + strconv.Itoa(f.Line)
		}
		at = append(at, "  "+where+" ("+f.Kind+")")
	}
	if len(at) == 0 {
		return nil
	}
	note := "The gitleaks:allow marker on these lines is not registered, so it does not count:"
	how := "To register it, add an entry with id and why under reasons in .privguard/allow.yaml and get it into the base commit " +
		"(a change cannot register its own reason), then write privguard:allow <id> on the line, beside gitleaks:allow."
	return append(append([]string{note}, slices.Compact(at)...), how)
}

// Report is the finding text shown to the author: one "file@commit:line: kind
// [rule]" line per finding and a short instruction. It holds no matched text.
func (r *Refusal) Report(what string) string {
	lines := []string{what + " refused by privguard: the changes hold something that must not be published; remove it (the matched text is not shown)"}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if l := f.String(); !seen[l] {
			seen[l] = true
			lines = append(lines, l)
		}
	}
	lines = append(lines, r.unregisteredNote()...)
	lines = append(lines, ImageNotes(r.Findings)...)
	if hints := hintLines(r.Findings); len(hints) > 0 {
		lines = append(lines, "What the rules match and how to fix it:")
		lines = append(lines, hints...)
	}
	if len(r.Findings) > 0 {
		lines = append(lines, "Every commit is scanned on its own: a later commit that deletes or edits the value does not clear a hit in an earlier commit. "+
			"Rewrite the offending commit (amend or squash, then force-push the branch), or change the value itself.")
	}
	return strings.Join(lines, "\n")
}

// PushGate scans a commit range: every commit's added lines (for a merge: the
// lines no parent has, i.e. the conflict resolution) with P1, P2 and the terms
// list at TermsPath, the files it adds or changes (P3: type, size, binary), and
// every commit's metadata (P4). Run it before changes are integrated and again
// before a push. An inline allow marker is honoured only with a reason
// registered in .privguard/allow.yaml as it is at base, so the code being
// scanned cannot exempt itself: "privguard:allow <id>" exempts what it does in
// PushCheck, and gitleaks:allow counts only on a line that has such a
// registered "privguard:allow <id>" too. A zero TermsPath is a configuration error, not "no terms".
type PushGate struct {
	TermsPath string
	// ProjectTermsPath is the project's own list; empty means none.
	// Its terms are added to those of TermsPath.
	ProjectTermsPath string
	// BuiltinOnly scans with the built-in rules only and needs no terms list,
	// for a pre-submit run by an author who must not read the private terms;
	// the full gate runs later.
	BuiltinOnly bool
	// OwnSecrets are secret values the caller holds; a commit that adds one is
	// refused. Never printed.
	OwnSecrets []string
	// Approved gives the project's approved images in force; nil: none.
	Approved func() []ApprovedImage
	// Warn receives the advisory findings as one text (no values); nil drops
	// them. They never refuse the push.
	Warn func(string)
}

// Check scans base..head in dir. It returns *Refusal when something matched
// and another error when the scan could not be done (an unreadable terms
// list, the repository failing); in both cases nothing may be pushed or merged.
func (g PushGate) Check(ctx context.Context, dir, base, head string) error {
	var terms []string
	if !g.BuiltinOnly {
		if g.TermsPath == "" {
			return errors.New("privguard: gate has no terms path configured")
		}
		var err error
		if terms, err = LoadTermsAll(g.TermsPath, g.ProjectTermsPath); err != nil {
			return err
		}
	}
	var approved []ApprovedImage
	if g.Approved != nil {
		approved = g.Approved()
	}
	sc, err := New(Config{Literals: terms, AllowReasons: allowReasonsAt(ctx, dir, base), OwnSecrets: g.OwnSecrets, Approved: approved})
	if err != nil {
		return err
	}
	sc.needReason = true
	known, err := typesAt(ctx, dir, base)
	if err != nil {
		return err
	}
	out, said, err := sc.checkRevs(ctx, dir, known, base+".."+head)
	if err != nil {
		return err
	}
	if g.Warn != nil && len(said.advice) > 0 {
		g.Warn(AdviceText(said.advice))
	}
	if len(out) > 0 {
		return &Refusal{Findings: out}
	}
	return nil
}

// checkRevs scans every commit selected by revs (rev-list arguments), content
// and metadata.
func (sc *Scanner) checkRevs(ctx context.Context, dir string, known map[string]bool, revs ...string) (out []Finding, said notes, err error) {
	commits, err := listRevisions(ctx, dir, revs...)
	if err != nil {
		return nil, notes{}, err
	}
	for _, c := range commits {
		fs, n, err := sc.scanCommit(ctx, dir, c.id, c.parents, known)
		if err != nil {
			return nil, notes{}, err
		}
		out = append(out, fs...)
		said.advice = append(said.advice, n.advice...)
		said.precise = append(said.precise, n.precise...)
	}
	ids := make([]string, len(commits))
	for i, c := range commits {
		ids[len(ids)-1-i] = c.id // the metadata is reported new commits first
	}
	read, err := readCommits(ctx, dir, ids)
	if err != nil {
		return nil, notes{}, err
	}
	for _, c := range read {
		out = append(out, sc.CheckCommit(c)...)
	}
	return out, said, nil
}

// revision is a commit and what it is compared with.
type revision struct {
	id      string
	parents []string
}

// listRevisions lists the commits selected by revs (rev-list arguments), old
// ones first. A root commit is compared with the empty tree, so "from the
// first commit" works.
func listRevisions(ctx context.Context, dir string, revs ...string) ([]revision, error) {
	args := append([]string{"rev-list", "--reverse", "--parents"}, revs...)
	lines, err := gitOut(ctx, dir, append(args, "--")...)
	if err != nil {
		return nil, err
	}
	var out []revision
	for _, l := range strings.Split(string(lines), "\n") {
		ids := strings.Fields(l)
		if len(ids) == 0 {
			continue
		}
		parents := ids[1:]
		if len(parents) == 0 {
			empty, err := emptyTree(ctx, dir)
			if err != nil {
				return nil, err
			}
			parents = []string{empty}
		}
		out = append(out, revision{id: ids[0], parents: parents})
	}
	return out, nil
}

// emptyTree is the id of the empty tree in dir's object format.
func emptyTree(ctx context.Context, dir string) (string, error) {
	out, err := gitOut(ctx, dir, "hash-object", "-t", "tree", "--stdin")
	return strings.TrimSpace(string(out)), err
}

// typesAt returns the file extensions (lower case, with the dot) tracked at
// base: the file types the project already has.
func typesAt(ctx context.Context, dir, base string) (map[string]bool, error) {
	raw, err := gitOut(ctx, dir, "-c", "core.quotepath=off", "ls-tree", "-r", "-z", "--name-only", base)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, name := range strings.Split(string(raw), "\x00") {
		if name == "" {
			continue
		}
		if ext := strings.ToLower(path.Ext(path.Base(name))); ext != "" && !forbiddenExts()[ext] {
			known[ext] = true
		}
	}
	return known, nil
}

// allowReasonsAt reads the registered reason ids from base. Any failure means
// no reasons: the stricter reading.
func allowReasonsAt(ctx context.Context, dir, base string) []string {
	raw, err := gitOut(ctx, dir, "cat-file", "blob", base+":.privguard/allow.yaml")
	if err != nil {
		return nil
	}
	ids, err := ParseAllowReasons(raw)
	if err != nil {
		return nil
	}
	return ids
}

// diffName is the name in a diff header line. Git C-quotes a name holding a
// quote, backslash or control byte, and ends one holding a space with a tab.
func diffName(s string) string {
	s = strings.TrimSuffix(s, "\t")
	if u, err := strconv.Unquote(s); err == nil {
		return u
	}
	return s
}

func gitOut(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = gitEnv(ctx)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("privguard: git failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// AdviceText is the text of advisory findings: one "file:line: kind" line
// each and a short note. It holds no matched text.
func AdviceText(advice []Finding) string {
	lines := []string{"privguard advisory (not blocking): a random-looking value follows a key/secret/token/password name; if it is a credential, remove it"}
	seen := map[string]bool{}
	for _, f := range advice {
		if l := f.String(); !seen[l] {
			seen[l] = true
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}
