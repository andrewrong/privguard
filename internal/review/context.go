package review

import (
	"cmp"
	"slices"
)

// addContext puts before and after the new lines of b the lines around them,
// those that an earlier batch gave as new included. It only fills the spare
// bytes the new lines leave, so that context costs none of them their place:
// the nearest lines first, and none when the note that explains them does not
// fit too.
func (b *Batch) addContext(spare int) {
	var near []neighbour
	for rows := b.rows; len(rows) > 0; {
		// A header and the new lines of its block.
		end := 1
		for end < len(rows) && rows[end].line != nil {
			end++
		}
		near = append(near, neighbours(rows[1:end])...)
		rows = rows[end:]
	}
	slices.SortStableFunc(near, func(x, y neighbour) int { return cmp.Compare(x.distance, y.distance) })
	spare -= len(contextNote)
	chosen := map[*Block][]row{}
	for _, n := range near {
		if size := len(n.String()); size <= spare {
			spare -= size
			chosen[n.block] = append(chosen[n.block], n.row)
			b.context = true
		}
	}
	if !b.context {
		return
	}
	var out []row
	for i := 0; i < len(b.rows); {
		header, end := b.rows[i], i+1
		for end < len(b.rows) && b.rows[end].line != nil {
			end++
		}
		lines := append(chosen[header.block], b.rows[i+1:end]...)
		slices.SortFunc(lines, func(x, y row) int { return cmp.Compare(x.line.Number, y.line.Number) })
		out = append(append(out, header), lines...)
		i = end
	}
	b.rows = out
}

// neighbour is a line of context and how many lines it is from a new one.
type neighbour struct {
	row
	distance int
}

// neighbours are the lines that may be context for segment, the new lines of
// one block in one batch.
func neighbours(segment []row) []neighbour {
	if len(segment) == 0 {
		return nil
	}
	block := segment[0].block
	var out []neighbour
	add := func(l *Line) {
		at, _ := slices.BinarySearchFunc(segment, l.Number, func(r row, n int) int { return cmp.Compare(r.line.Number, n) })
		distance := block.radius + 1
		if at < len(segment) {
			distance = min(distance, segment[at].line.Number-l.Number)
		}
		if at > 0 {
			distance = min(distance, l.Number-segment[at-1].line.Number)
		}
		if distance <= block.radius {
			out = append(out, neighbour{row{block: block, line: l, context: true}, distance})
		}
	}
	for i := range block.around {
		add(&block.around[i])
	}
	// The lines before the first one of segment were read in earlier batches.
	for i := 0; i < len(block.Lines) && block.Lines[i].Number < segment[0].line.Number; i++ {
		add(&block.Lines[i])
	}
	return out
}
