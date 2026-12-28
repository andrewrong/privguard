package review

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Batches cuts what follows the position into batches of at most maxBytes
// bytes of text. A block may be cut between two lines; its header is then
// repeated. A line that does not fit into a batch with nothing but its header
// is passed over. Without new content there is no batch.
func (m *Material) Batches(maxBytes int) ([]Batch, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("review: a batch of at most %d bytes holds nothing", maxBytes)
	}
	var out []Batch
	var current Batch
	size := 0   // bytes of the rows of current
	headed := 0 // the number of the block whose header is the last one in current
	finish := func(next Position) {
		current.addContext(maxBytes - size)
		current.Text, current.Next = current.render(), next
		out = append(out, current)
		current, size = Batch{}, 0
	}
	for i := range m.Blocks {
		b := &m.Blocks[i]
		header := b.header()
		for n := range b.Lines {
			l := &b.Lines[n]
			if i < m.start.Block || i == m.start.Block && n < m.start.Line {
				continue // read before
			}
			at := Position{Done: m.start.Done, Target: m.start.Target, Block: i, Line: n}
			line := row{block: b, line: l}.String()
			if len(header)+len(line) > maxBytes {
				current.Unread = append(current.Unread, Place{Block: b.Number, Commit: b.Commit, Name: b.Name, Line: l.Number})
				continue
			}
			whole := header + line
			if headed == b.Number && size+len(line) <= maxBytes {
				whole = line
			} else if size+len(whole) > maxBytes {
				finish(at)
			}
			if whole != line {
				current.rows = append(current.rows, row{block: b})
			}
			current.rows = append(current.rows, row{block: b, line: l})
			size += len(whole)
			headed = b.Number
		}
	}
	if size > 0 || len(current.Unread) > 0 {
		finish(m.End)
	}
	return out, nil
}

// render is the text of the rows of b.
func (b Batch) render() string {
	var text strings.Builder
	for _, r := range b.rows {
		text.WriteString(r.String())
	}
	return text.String()
}

// String is the row as the model is given it.
func (r row) String() string {
	switch {
	case r.line == nil:
		return r.block.header()
	case r.context:
		return fmt.Sprintf("%d| %s\n", r.line.Number, r.line.Text)
	}
	return fmt.Sprintf("%d: %s\n", r.line.Number, r.line.Text)
}

// header is the line before the lines of b. A line of content starts with its
// number, so none can pass for a header; a name comes after the mark, so none
// can pass for one.
func (b Block) header() string {
	what := "commit message"
	if !b.Message {
		what = "file " + shown(b.Name) // a line break in a name ends no header
	}
	if b.mark != nil {
		what = b.mark.String() + " " + what
	}
	return fmt.Sprintf("#%d %s (commit %s)\n", b.Number, what, short(b.Commit))
}

// shown is name on one line, quoted when it holds a control character.
func shown(name string) string {
	if strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(name)
	}
	return name
}

func short(commit string) string { return commit[:min(len(commit), 8)] }
