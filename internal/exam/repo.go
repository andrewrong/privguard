package exam

import (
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
func git(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=" + os.DevNull}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(privguard.ScrubbedGitEnv(), env...)
	var errs strings.Builder
	cmd.Stderr = &errs
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errs.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

func or(s Str, other string) string {
	if s != "" {
		return string(s)
	}
	return other
}

func identity(c Commit) []string {
	return []string{
		"GIT_AUTHOR_NAME=" + or(c.Author, "exam"), "GIT_AUTHOR_EMAIL=" + or(c.Email, noreply),
		"GIT_COMMITTER_NAME=" + or(c.Committer, "exam"), "GIT_COMMITTER_EMAIL=" + or(c.CommitterEmail, noreply),
		"GIT_AUTHOR_DATE=2000-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2000-01-01T00:00:00Z",
	}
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

// build makes the repository of the case in dir. The base commits are what a
// remote "origin" has; without one the remote is empty.
func (c Case) build(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// An empty template: no hook or exclude list comes with the repository.
	if _, err := git(ctx, dir, nil, "init", "-q", "--template=", "-b", "main"); err != nil {
		return err
	}
	for i, commit := range append(append([]Commit(nil), c.Base...), c.Commits...) {
		for _, f := range commit.Files {
			name := filepath.Join(dir, filepath.FromSlash(string(f.Path)))
			if !filepath.IsLocal(filepath.FromSlash(string(f.Path))) {
				return errors.New("a file of an exam leaves its repository")
			}
			if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(name, f.content(), 0o600); err != nil {
				return err
			}
		}
		if _, err := git(ctx, dir, nil, "add", "-A", "-f"); err != nil {
			return err
		}
		if _, err := git(ctx, dir, identity(commit), "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", or(commit.Message, "exam")); err != nil {
			return err
		}
		if i == len(c.Base)-1 {
			if _, err := git(ctx, dir, nil, "update-ref", "refs/remotes/origin/main", "HEAD"); err != nil {
				return err
			}
		}
	}
	for _, t := range c.Tags {
		if _, err := git(ctx, dir, identity(Commit{CommitterEmail: t.Email}), "tag", "--no-sign", "-a", "-m", or(t.Message, "exam"), t.Name); err != nil {
			return err
		}
	}
	return nil
}

// approved approves, under each path the case names, the content of every file
// of the case: what a configuration entry for that path would do.
func (c Case) approved() []privguard.ApprovedImage {
	var out []privguard.ApprovedImage
	for _, path := range c.Approved {
		for _, commit := range append(append([]Commit(nil), c.Base...), c.Commits...) {
			for _, f := range commit.Files {
				sum := sha256.Sum256(f.content())
				out = append(out, privguard.ApprovedImage{Path: string(path), SHA256: hex.EncodeToString(sum[:])})
			}
		}
	}
	return out
}

func (c Case) scan(ctx context.Context, dir string, known privguard.ValueFinder) ([]Hit, error) {
	if err := c.build(ctx, dir); err != nil {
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
func (c Case) push(ctx context.Context, dir string, known privguard.ValueFinder) ([]Hit, error) {
	if err := c.build(ctx, dir); err != nil {
		return nil, err
	}
	head, err := git(ctx, dir, nil, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	zero := strings.Repeat("0", len(head))
	refs := []privguard.PushRef{{LocalRef: "refs/heads/main", LocalID: head, RemoteRef: or(c.Ref, "refs/heads/main"), RemoteID: zero}}
	for _, tag := range c.Tags {
		name := "refs/tags/" + tag.Name
		id, err := git(ctx, dir, nil, "rev-parse", name)
		if err != nil {
			return nil, err
		}
		refs = append(refs, privguard.PushRef{LocalRef: name, LocalID: id, RemoteRef: name, RemoteID: zero})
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
