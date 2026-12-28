package review

import (
	"fmt"
	"regexp"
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
	for at, more := m.start, true; more; {
		var b Batch
		if b, more = m.batch(at, maxBytes, 0); more {
			out = append(out, b)
			at, more = b.Next, b.Next != m.End
		}
	}
	return out, nil
}

// batch is the first batch from the position at, or false when nothing is left.
// With maxLines it holds at most that many new lines and no context, so that
// it is no more than a part of a batch that was asked about before.
func (m *Material) batch(at Position, maxBytes, maxLines int) (Batch, bool) {
	var current Batch
	size, lines := 0, 0 // bytes and new lines of the rows of current
	headed := 0         // the number of the block whose header is the last one in current
	finish := func(next Position) (Batch, bool) {
		if maxLines == 0 {
			current.addContext(maxBytes - size)
		}
		current.Text, current.Next = current.render(), next
		return current, true
	}
	for i := at.Block; i < len(m.Blocks) && at != m.End; i++ {
		b := &m.Blocks[i]
		header := b.header()
		first := 0
		if i == at.Block {
			first = at.Line
		}
		for n := first; n < len(b.Lines); n++ {
			l := &b.Lines[n]
			line := row{block: b, line: l}.String()
			if len(header)+len(line) > maxBytes {
				current.Unread = append(current.Unread, Place{Block: b.Number, Commit: b.Commit, Name: b.Name, Line: l.Number})
				continue
			}
			whole := header + line
			if headed == b.Number && size+len(line) <= maxBytes {
				whole = line
			}
			if size+len(whole) > maxBytes || maxLines > 0 && lines == maxLines {
				return finish(Position{Done: at.Done, Target: at.Target, Block: i, Line: n})
			}
			if whole != line {
				current.rows = append(current.rows, row{block: b})
			}
			current.rows = append(current.rows, row{block: b, line: l})
			size += len(whole)
			lines++
			headed = b.Number
		}
	}
	if size > 0 || len(current.Unread) > 0 {
		return finish(m.End)
	}
	return Batch{}, false
}

// newLines are the rows of the lines b asks about.
func (b Batch) newLines() []row {
	var out []row
	for _, r := range b.rows {
		if r.line != nil && !r.context {
			out = append(out, r)
		}
	}
	return out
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
		return fmt.Sprintf("%d| %s\n", r.line.Number, oneLine(r.line.Text))
	}
	return fmt.Sprintf("%d: %s\n", r.line.Number, oneLine(r.line.Text))
}

// breaking matches the control characters but the tab, and the separators of
// Unicode: some readers start a new line at them.
var breaking = regexp.MustCompile(`[^\P{Cc}\t]|[\x{2028}\x{2029}]`)

// oneLine is a line as it is sent: without the carriage return of a CRLF
// ending, and with every other such character written as an escape, so that no
// text can pass for a line of its own. IDs are made of the line as it is.
func oneLine(text string) string {
	return breaking.ReplaceAllStringFunc(strings.TrimSuffix(text, "\r"), func(c string) string {
		quoted := strconv.QuoteToASCII(c)
		return quoted[1 : len(quoted)-1]
	})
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
