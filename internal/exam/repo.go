package exam

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/andrewrong/privguard"
)

const noreply = "exam@users.noreply.example"

// newTypeReminder is how the reminder of new file types starts.
const newTypeReminder = "privguard reminder (not blocking): file-type-not-allowed"

// git runs git on the repository in dir with the environment privguard itself
// uses, so that no setting, template or hook of the user applies.
func git(ctx context.Context, dir string, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=" + os.DevNull}, args...)...)
	cmd.Dir = dir
	cmd.Env = privguard.ScrubbedGitEnv()
	cmd.Stdin = bytes.NewReader(stdin)
	var errs strings.Builder
	cmd.Stderr = &errs
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errs.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

// makeTemplate makes the empty repository in dir that every case starts from.
func makeTemplate(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// An empty template: no hook or exclude list comes with the repository.
	_, err := git(ctx, dir, nil, "init", "-q", "--template=", "-b", "main")
	return err
}

func or(s Str, other string) string {
	if s != "" {
		return string(s)
	}
	return other
}

func (f File) content() []byte {
	if f.Size > 0 {
		return []byte(strings.Repeat("a", f.Size))
	}
	var b strings.Builder
	for _, l := range f.Lines {
		b.WriteString(string(l) + "\n")
	}
	if f.Binary {
		b.WriteByte(0)
	}
	return []byte(b.String())
}

// build makes the repository of the case in dir, a copy of template with the
// commits and tags of the case. The base commits are what a remote "origin"
// has; without one the remote is empty. There is no working tree: the checks
// read what is committed.
func (c Case) build(ctx context.Context, template, dir string) error {
	if err := os.CopyFS(dir, os.DirFS(template)); err != nil {
		return err
	}
	stream, err := c.history()
	if err != nil {
		return err
	}
	if _, err = git(ctx, dir, stream, "fast-import", "--quiet"); err != nil {
		return err
	}
	if err := c.dropInnerRefs(ctx, dir); err != nil {
		return err
	}
	return c.addHeaders(ctx, dir)
}

// addHeaders writes the last commit again with its headers, which fast-import
// cannot write.
func (c Case) addHeaders(ctx context.Context, dir string) error {
	var headers []string
	for i, commit := range c.allCommits() {
		if len(commit.Headers) == 0 {
			continue
		}
		if i != len(c.Base)+len(c.Commits)-1 || len(c.Branches)+len(c.Tags) > 0 {
			return errors.New("an exam has headers on a commit that cannot have them")
		}
		headers = texts(commit.Headers)
	}
	if headers == nil {
		return nil
	}
	raw, err := git(ctx, dir, nil, "cat-file", "commit", "refs/heads/main")
	if err != nil {
		return err
	}
	head, message, _ := strings.Cut(raw, "\n\n")
	object := head + "\n" + strings.Join(headers, "\n") + "\n\n" + message + "\n"
	id, err := git(ctx, dir, []byte(object), "hash-object", "-t", "commit", "-w", "--stdin", "--literally")
	if err != nil {
		return err
	}
	_, err = git(ctx, dir, nil, "update-ref", "refs/heads/main", id)
	return err
}

// dropInnerRefs removes the refs fast-import made for the nested tags.
func (c Case) dropInnerRefs(ctx context.Context, dir string) error {
	for _, t := range c.Tags {
		for in := t.Inner; in != nil; in = in.Inner {
			if _, err := git(ctx, dir, nil, "update-ref", "-d", "refs/tags/"+in.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// history is the input of "git fast-import" that makes the commits and tags.
func (c Case) history() ([]byte, error) {
	var b bytes.Buffer
	data := func(content []byte) {
		fmt.Fprintf(&b, "data %d\n%s\n", len(content), content)
	}
	signed := func(role string, name, email Str) {
		// 2000-01-01T00:00:00Z
		fmt.Fprintf(&b, "%s %s <%s> 946684800 +0000\n", role, or(name, "exam"), or(email, noreply))
	}
	// Every commit has a mark of its own, counted from 1.
	mark := 0
	// add puts commits on ref, the first on the commit marked from (0: on what
	// ref holds), and returns the mark of the last.
	add := func(ref string, from int, commits []Commit) (int, error) {
		for _, commit := range commits {
			mark++
			fmt.Fprintf(&b, "commit %s\nmark :%d\n", ref, mark)
			signed("author", commit.Author, commit.Email)
			signed("committer", commit.Committer, commit.CommitterEmail)
			data([]byte(or(commit.Message, "exam") + "\n"))
			if from > 0 {
				fmt.Fprintf(&b, "from :%d\n", from)
			}
			from = mark
			for _, f := range commit.Files {
				if !filepath.IsLocal(filepath.FromSlash(string(f.Path))) {
					return 0, errors.New("a file of an exam leaves its repository")
				}
				fmt.Fprintf(&b, "M 100644 inline %s\n", f.Path)
				data(f.content())
			}
		}
		return from, nil
	}
	const main = "refs/heads/main"
	tip, err := add(main, 0, c.Base)
	if err != nil {
		return nil, err
	}
	if tip > 0 {
		fmt.Fprintf(&b, "reset refs/remotes/origin/main\nfrom :%d\n\n", tip)
	}
	if tip, err = add(main, tip, c.Commits); err != nil {
		return nil, err
	}
	for _, branch := range c.Branches {
		if _, err := add("refs/heads/"+branch.Name, tip, branch.Commits); err != nil {
			return nil, err
		}
	}
	for _, t := range c.Tags {
		// A ref outside the branches: fast-import needs one for a commit.
		from, err := add("refs/exam/"+t.Name, tip, t.Commits)
		if err != nil {
			return nil, err
		}
		// write writes the tag, after the one it points to, and returns its mark.
		var write func(t Tag) int
		write = func(t Tag) int {
			target := from
			if t.Inner != nil {
				target = write(*t.Inner)
			}
			mark++
			fmt.Fprintf(&b, "tag %s\nmark :%d\nfrom :%d\n", t.Name, mark, target)
			signed("tagger", t.Tagger, t.Email)
			data([]byte(or(t.Message, "exam") + "\n"))
			return mark
		}
		write(t)
	}
	return b.Bytes(), nil
}

// approved approves, under each path the case names, the content of every file
// of the case: what a configuration entry for that path would do.
func (c Case) approved() []privguard.ApprovedImage {
	var out []privguard.ApprovedImage
	for _, path := range c.Approved {
		for _, commit := range c.allCommits() {
			for _, f := range commit.Files {
				sum := sha256.Sum256(f.content())
				out = append(out, privguard.ApprovedImage{Path: string(path), SHA256: hex.EncodeToString(sum[:])})
			}
		}
	}
	return out
}

func (c Case) scan(ctx context.Context, template, dir string, known privguard.ValueFinder) ([]Hit, error) {
	if err := c.build(ctx, template, dir); err != nil {
		return nil, err
	}
	check := privguard.PublicationCheck{Terms: texts(c.Words), Approved: c.approved(), Vault: known}
	found, err := check.Check(ctx, dir)
	if err != nil {
		return nil, err
	}
	var t tally
	t.add(false, found...)
	return t.hits, nil
}

// push checks the repository as "privguard check-push" does.
func (c Case) push(ctx context.Context, template, dir string, known privguard.ValueFinder) ([]Hit, error) {
	if err := c.build(ctx, template, dir); err != nil {
		return nil, err
	}
	names := []string{"HEAD"}
	for _, tag := range c.Tags {
		names = append(names, "refs/tags/"+tag.Name)
	}
	out, err := git(ctx, dir, nil, append([]string{"rev-parse"}, names...)...)
	if err != nil {
		return nil, err
	}
	ids := strings.Fields(out)
	if len(ids) != len(names) {
		return nil, fmt.Errorf("git rev-parse: %d ids for %d names", len(ids), len(names))
	}
	zero := strings.Repeat("0", len(ids[0]))
	refs := []privguard.PushRef{{LocalRef: "refs/heads/main", LocalID: ids[0], RemoteRef: or(c.Ref, "refs/heads/main"), RemoteID: zero}}
	for i, name := range names[1:] {
		refs = append(refs, privguard.PushRef{LocalRef: name, LocalID: ids[i+1], RemoteRef: name, RemoteID: zero})
	}
	var t tally
	check := privguard.PushCheck{Terms: texts(c.Words), NoMarkers: !c.Private, Approved: c.approved(), Types: c.Types,
		Vault: known, WarnNewTypes: c.Private, Warn: t.reminder}
	err = check.Check(ctx, dir, refs)
	var refused *privguard.Refusal
	switch {
	case errors.As(err, &refused):
		t.add(false, refused.Findings...)
	case err != nil:
		return nil, err
	}
	return t.hits, nil
}

// reminder counts the places a reminder of a push names: advisory findings and
// files of a new type. Reminders about test data are no hit of a rule.
func (t *tally) reminder(text string) {
	if head, names, ok := strings.Cut(text, "\n"); ok && strings.HasPrefix(head, newTypeReminder) {
		for _, name := range strings.Split(names, "\n") {
			t.count(Hit{Rule: privguard.RuleFiles, Kind: "file-type-not-allowed", File: name, Count: 1, Warn: true})
		}
		return
	}
	t.add(true, privguard.ParseReport(text)...)
}
