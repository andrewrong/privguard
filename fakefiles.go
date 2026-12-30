package privguard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/andrewrong/privguard/internal/manifest"
)

// Fake data written by "privguard fake --out" has a manifest beside it. A data
// file that does not match it is only reminded of: never a Finding, never a
// refusal. The manifest allows nothing: no rule reads it.

var errNoManifest = errors.New("the manifest is missing")

// StaleFakes is the reminder for the fake data files at HEAD of dir that do not
// match their manifest; "" when there is none.
func (c PublicationCheck) StaleFakes(ctx context.Context, dir string) (string, error) {
	sc, err := New(Config{Literals: c.Terms, Vault: c.Vault})
	if err != nil {
		return "", err
	}
	blobs, err := listBlobs(ctx, dir, "HEAD")
	if err != nil {
		return "", err
	}
	stale, err := sc.staleFakes(ctx, dir, blobs, nil)
	if err != nil {
		return "", err
	}
	return staleText(stale), nil
}

// pushedFakes is the reminder for the fake data files that the new commits of
// the tips touch, the data or its manifest, as they are at the tip: a "name: why"
// line for each that does not match.
func (sc *Scanner) pushedFakes(ctx context.Context, dir string, tips []string) ([]string, error) {
	var stale []string
	for _, tip := range tips {
		// A tip without a fake data file has nothing to remind of, whatever its
		// commits touch: they are not walked.
		blobs, err := listBlobs(ctx, dir, tip)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(blobs, isFakeData) {
			continue
		}
		commits, err := listRevisions(ctx, dir, tip, "--not", "--remotes")
		if err != nil {
			return nil, err
		}
		touched := map[string]bool{}
		for _, c := range commits {
			names, err := differingNames(ctx, dir, c.id, c.parents, "AMTD")
			if err != nil {
				return nil, err
			}
			for _, name := range names {
				touched[name] = true
				for _, data := range manifest.DataNames(name) {
					touched[data] = true
				}
			}
		}
		if len(touched) == 0 {
			continue
		}
		found, err := sc.staleFakes(ctx, dir, blobs, touched)
		if err != nil {
			return nil, err
		}
		stale = append(stale, found...)
	}
	return stale, nil
}

func isFakeData(b blobRef) bool {
	_, ok := manifest.Name(b.name)
	return ok
}

// staleFakes says "name: why" for each fake data file of blobs, the files of one
// commit, that does not match its manifest; only the names in among, when it is
// not nil.
func (sc *Scanner) staleFakes(ctx context.Context, dir string, blobs []blobRef, among map[string]bool) ([]string, error) {
	ids := map[string]string{}
	for _, b := range blobs {
		ids[b.name] = b.sha
	}
	var out []string
	for _, b := range blobs {
		metaName, ok := manifest.Name(b.name)
		if !ok || among != nil && !among[b.name] {
			continue
		}
		why := errNoManifest
		if _, shared := ids[manifest.Other(b.name)]; shared {
			why = manifest.ErrShared
		} else if id, there := ids[metaName]; there {
			data, err := gitOut(ctx, dir, "cat-file", "blob", b.sha)
			if err != nil {
				return nil, err
			}
			meta, err := gitOut(ctx, dir, "cat-file", "blob", id)
			if err != nil {
				return nil, err
			}
			why = manifest.Verify(data, meta)
		}
		if why != nil {
			out = append(out, fmt.Sprintf("%s: %v", sc.Redact(b.name), why))
		}
	}
	return out, nil
}

// staleText is the reminder of the lines stale: each once, at most maxPlaces.
func staleText(stale []string) string {
	if len(stale) == 0 {
		return ""
	}
	slices.Sort(stale)
	stale = slices.Compact(stale)
	lines := []string{"privguard reminder (not blocking): fake data does not match its manifest; write it again with privguard fake --out"}
	lines = append(lines, stale[:min(len(stale), maxPlaces)]...)
	if more := len(stale) - maxPlaces; more > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(lines, "\n")
}
