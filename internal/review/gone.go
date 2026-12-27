package review

import (
	"context"
	"slices"

	"github.com/andrewrong/privguard"
)

// dropGone removes the findings whose line is not in their file at HEAD any
// more and returns them. A finding in a commit message stays, and so does one
// in a file that is not read any more (binary, too large).
func (r *run) dropGone(ctx context.Context) ([]Finding, error) {
	wanted := map[string]bool{}
	for _, f := range r.store.Findings {
		if f.File != "" {
			wanted[f.File] = true
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}
	texts, err := privguard.TreeTexts(ctx, r.opt.Dir, "HEAD")
	if err != nil {
		return nil, err
	}
	present, unread := map[string]bool{}, map[string]bool{}
	for _, t := range texts {
		// Which file a withheld name stands for is not stored: any may be it.
		if !wanted[t.Path] && !wanted[WithheldName] {
			continue
		}
		if t.Unread != "" {
			unread[t.Path], unread[shownName(r.sc, t.Path)] = true, true
		}
		for _, l := range t.Lines {
			present[lineID(r.store.key, t.Path, l.Text)] = true
		}
	}
	var gone []Finding
	r.store.Findings = slices.DeleteFunc(r.store.Findings, func(f Finding) bool {
		if f.File == "" || unread[f.File] || present[f.ID] {
			return false
		}
		gone = append(gone, f)
		return true
	})
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, r.store.save()
}
