package exam

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// templates are the repositories of one run that cases share. Cases begin
// alike (an empty repository, then the same commits), so each beginning is
// made once, and a case gets a copy of it to add its own to.
type templates struct {
	root string
	made map[string]template // by the steps that made it
}

type template struct{ dir, head string }

// step is one thing done to a repository: a commit, or (nil) telling it that
// the remote has what is there.
type step struct{ Commit *Commit }

func newTemplates(root string) *templates {
	return &templates{root: root, made: map[string]template{}}
}

// steps are what makes the repository of the case. The base commits are what a
// remote "origin" has; without one the remote is empty.
func (c Case) steps() []step {
	var out []step
	for i := range c.Base {
		out = append(out, step{&c.Base[i]})
	}
	if len(c.Base) > 0 {
		out = append(out, step{})
	}
	for i := range c.Commits {
		out = append(out, step{&c.Commits[i]})
	}
	return out
}

// build makes the repository of the case in dir and returns the id of its
// HEAD, "" when it has no commit.
func (t *templates) build(ctx context.Context, c Case, dir string) (string, error) {
	at, err := t.after(ctx, c.steps())
	if err != nil {
		return "", err
	}
	if err := os.CopyFS(dir, os.DirFS(at.dir)); err != nil {
		return "", fmt.Errorf("copy a repository: %w", err)
	}
	for _, tag := range c.Tags {
		if _, err := git(ctx, dir, identity(Commit{CommitterEmail: tag.Email}), "tag", "--no-sign", "-a", "-m", or(tag.Message, "exam"), tag.Name); err != nil {
			return "", err
		}
	}
	return at.head, nil
}

// after is the repository the steps make.
func (t *templates) after(ctx context.Context, steps []step) (template, error) {
	raw, err := json.Marshal(steps)
	if err != nil {
		return template{}, err
	}
	key := string(raw)
	if at, ok := t.made[key]; ok {
		return at, nil
	}
	at, err := t.make(ctx, steps)
	if err != nil {
		return template{}, err
	}
	t.made[key] = at
	return at, nil
}

// make makes the repository of the steps from that of all but the last one.
func (t *templates) make(ctx context.Context, steps []step) (template, error) {
	var before template
	if len(steps) > 0 {
		var err error
		if before, err = t.after(ctx, steps[:len(steps)-1]); err != nil {
			return template{}, err
		}
	}
	// Numbered after the one before it is made, so no two share a directory.
	at := template{dir: filepath.Join(t.root, fmt.Sprintf("template-%d", len(t.made))), head: before.head}
	if len(steps) == 0 {
		if err := os.MkdirAll(at.dir, 0o700); err != nil {
			return at, err
		}
		// An empty template: no hook or exclude list comes with the repository.
		_, err := git(ctx, at.dir, nil, "init", "-q", "--template=", "-b", "main")
		return at, err
	}
	if err := os.CopyFS(at.dir, os.DirFS(before.dir)); err != nil {
		return at, fmt.Errorf("copy a repository: %w", err)
	}
	head, err := apply(ctx, at, steps[len(steps)-1])
	at.head = head
	return at, err
}

// apply does one step to the repository at and returns its HEAD.
func apply(ctx context.Context, at template, s step) (string, error) {
	if s.Commit == nil {
		_, err := git(ctx, at.dir, nil, "update-ref", "refs/remotes/origin/main", "HEAD")
		return at.head, err
	}
	for _, f := range s.Commit.Files {
		if err := f.write(at.dir); err != nil {
			return "", err
		}
	}
	if _, err := git(ctx, at.dir, nil, "add", "-A", "-f"); err != nil {
		return "", err
	}
	if _, err := git(ctx, at.dir, identity(*s.Commit), "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", or(s.Commit.Message, "exam")); err != nil {
		return "", err
	}
	return git(ctx, at.dir, nil, "rev-parse", "HEAD")
}
