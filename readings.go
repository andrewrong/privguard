package privguard

import (
	"cmp"
	"slices"

	"github.com/andrewrong/privguard/internal/escape"
)

// A line is read as it is written and, when it holds escapes or percent codes,
// once more with those as the characters they stand for (internal/escape). What
// either reading finds counts; spans are of the line as it is written.

// bothReadings are the hits read finds in line and in its decoded reading.
func bothReadings(line string, read func(string) []hit) []hit {
	hs := read(line)
	decoded, ok := escape.Decode(line)
	if !ok {
		return hs
	}
	again := read(decoded.Text)
	type end struct {
		kind string
		e    int
	}
	starts := map[end]int{} // the last start of a decoded hit
	for i := range again {
		again[i].s, again[i].e = decoded.Origin(again[i].s, again[i].e)
		at := end{again[i].kind, again[i].e}
		starts[at] = max(starts[at], again[i].s)
	}
	// A match of the written line may begin with a code, or with the last
	// characters of one ("n" of a line break): where the decoded reading shows
	// that the value starts later, those are no part of it.
	for i, h := range hs {
		value, ok := starts[end{h.kind, h.e}]
		for after, in := decoded.Code(h.s); ok && in && after <= value; after, in = decoded.Code(hs[i].s) {
			hs[i].s = after
		}
	}
	return addUncovered(hs, again)
}

// addUncovered appends to hs those of again that no hit of their kind in
// either list covers: one value found by both readings is one hit.
func addUncovered(hs, again []hit) []hit {
	held := len(hs)
	all := append(hs, again...)
	order := make([]int, len(all))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := all[a], all[b]
		return cmp.Or(cmp.Compare(x.kind, y.kind), cmp.Compare(x.s, y.s), cmp.Compare(y.e, x.e))
	})
	covered := make([]bool, len(all))
	kind, end := "", 0
	for _, i := range order {
		h := all[i]
		if h.kind == kind && h.e <= end {
			covered[i] = i >= held
			continue
		}
		kind, end = h.kind, h.e
	}
	out := all[:held]
	for i := held; i < len(all); i++ {
		if !covered[i] {
			out = append(out, all[i])
		}
	}
	return out
}
