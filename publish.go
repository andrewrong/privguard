package privguard

import (
	"cmp"
	"context"
	"strings"
)

// ScanPublication judges a local repository as a first publication: nothing of
// it is on a remote yet, so the whole tree at HEAD (as ScanTree sees it) and
// every commit from the root to the tip of every local branch, tag and HEAD
// (added lines, files, author and committer identity, messages; as PushGate
// sees a range) and every annotated tag must be clean. A value deleted from the tree is still in the history
// that would be pushed, so the commits are scanned on their own.
//
// approved are the project's approved images.
//
// terms is the owner's list (global plus the project's). No inline allow
// markers are honoured: there is no earlier state of the repository to
// register their reasons in. Findings name path:line for the tree and
// path@<short id>:line or commit:<id> for the history; they never hold the
// matched text.
func ScanPublication(ctx context.Context, dir string, terms []string, approved ...ApprovedImage) ([]Finding, error) {
	return PublicationCheck{Terms: terms, Approved: approved}.Check(ctx, dir)
}

// PublicationCheck is ScanPublication with everything it can look for.
type PublicationCheck struct {
	// Terms is the owner's words list.
	Terms    []string
	Approved []ApprovedImage
	// Vault finds real values (see LoadVault); nil finds none.
	Vault ValueFinder
	zones *zoneNames // see Config.zones
}

// Check judges the repository dir as ScanPublication does.
func (c PublicationCheck) Check(ctx context.Context, dir string) ([]Finding, error) {
	zones := cmp.Or(c.zones, newZoneNames())
	_, out, err := scanTree(ctx, dir, "HEAD", c.Terms, c.Vault, true, zones)
	if err != nil {
		return nil, err
	}
	sc, err := New(Config{Literals: c.Terms, NoMarkers: true, Approved: c.Approved, Vault: c.Vault, zones: zones})
	if err != nil {
		return nil, err
	}
	known, err := typesAt(ctx, dir, "HEAD")
	if err != nil {
		return nil, err
	}
	hist, _, err := sc.checkRevs(ctx, dir, known, "--branches", "--tags", "HEAD")
	if err != nil {
		return nil, err
	}
	tags, err := gitOut(ctx, dir, "for-each-ref", "--format=%(objectname)", "refs/tags")
	if err != nil {
		return nil, err
	}
	names, err := New(Config{Literals: c.Terms, NoMarkers: true, Vault: c.Vault, zones: zones})
	if err != nil {
		return nil, err
	}
	for _, id := range strings.Fields(string(tags)) {
		_, chain, err := peel(ctx, dir, id)
		if err != nil {
			return nil, err
		}
		for _, t := range chain {
			hist = append(hist, names.checkTag(t)...)
		}
	}
	return append(out, hist...), nil
}
