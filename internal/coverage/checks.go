package coverage

import (
	"context"
	"errors"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/review"
)

// Checks are the checks of the ways out. A test puts one that reports nothing
// in place of one, to see that the cases of that way out go through it.
type Checks struct {
	// File judges a file of a commit.
	File func(sc *privguard.Scanner, name string, content []byte) []privguard.Finding
	// Message judges a commit message with its identities.
	Message func(sc *privguard.Scanner, c privguard.Commit) []privguard.Finding
	// Branch judges the names of the refs of a push, Push what is pushed.
	Branch, Push func(ctx context.Context, c privguard.PushCheck, dir string, refs []privguard.PushRef) error
	// PR judges the title and body of a pull request, and gives the text as it
	// is sent.
	PR func(sc *privguard.Scanner, text string) ([]privguard.Finding, string)
	// Gate judges a commit range before it is merged.
	Gate func(ctx context.Context, g privguard.PushGate, dir, base, head string) error
	// Review gives what the daily review would send of a repository, of which
	// committed is what it holds.
	Review func(ctx context.Context, req review.Request, committed []Document) ([]Document, error)
}

// Document is a file of a repository: its path and its lines.
type Document struct {
	Name  string
	Lines []string
}

// RealChecks are the entry points of privguard.
func RealChecks() Checks {
	return Checks{
		File:    (*privguard.Scanner).Scan,
		Message: (*privguard.Scanner).CheckCommit,
		Branch:  checkPush,
		Push:    checkPush,
		PR: func(sc *privguard.Scanner, text string) ([]privguard.Finding, string) {
			return sc.ScanText("pr", text), sc.Redact(text)
		},
		Gate: func(ctx context.Context, g privguard.PushGate, dir, base, head string) error {
			return g.Check(ctx, dir, base, head)
		},
		Review: collect,
	}
}

func checkPush(ctx context.Context, c privguard.PushCheck, dir string, refs []privguard.PushRef) error {
	return c.Check(ctx, dir, refs)
}

// collect is what review.Collect hands out for a whole tree: one document for
// each committed file, in their order.
func collect(ctx context.Context, req review.Request, committed []Document) ([]Document, error) {
	m, err := review.Collect(ctx, req)
	if err != nil {
		return nil, err
	}
	// A name may be withheld: the blocks are known by their order, which needs
	// one for every file.
	if len(m.Blocks) != len(committed) {
		return nil, errors.New("the review does not hold every file")
	}
	var out []Document
	for _, b := range m.Blocks {
		d := Document{Name: b.Name}
		for _, l := range b.Lines {
			d.Lines = append(d.Lines, l.Text)
		}
		out = append(out, d)
	}
	return out, nil
}
