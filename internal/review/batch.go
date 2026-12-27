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
	var text strings.Builder
	headed := 0 // the number of the block whose header is the last one in text
	finish := func(next Position) {
		current.Text, current.Next = text.String(), next
		out = append(out, current)
		current = Batch{}
		text.Reset()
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
			line := fmt.Sprintf("%d: %s\n", l.Number, l.Text)
			if len(header)+len(line) > maxBytes {
				current.Unread = append(current.Unread, Place{Block: b.Number, Commit: b.Commit, Name: b.Name, Line: l.Number})
				continue
			}
			whole := header + line
			if headed == b.Number && text.Len()+len(line) <= maxBytes {
				whole = line
			} else if text.Len()+len(whole) > maxBytes {
				finish(at)
			}
			if whole != line {
				current.rows = append(current.rows, row{block: b})
			}
			current.rows = append(current.rows, row{block: b, line: l})
			text.WriteString(whole)
			headed = b.Number
		}
	}
	if text.Len() > 0 || len(current.Unread) > 0 {
		finish(m.End)
	}
	return out, nil
}

// header is the line before the lines of b. A line of content starts with its
// number, so none can pass for a header.
func (b Block) header() string {
	what := "commit message"
	if !b.Message {
		what = "file " + shown(b.Name) // a line break in a name ends no header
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
