package fake

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
)

// document is what is faked as one: a JSON value, or one on each line.
type document struct {
	roots []*node
	lines [][]byte // the lines of JSONL input; nil for one JSON value
	at    []int    // the index in lines of each root
}

// jsonSpace is what may stand around a JSON value on its line.
const jsonSpace = " \t\r"

func parseDocument(input []byte, jsonl bool) (document, error) {
	if !jsonl {
		root, err := parse(input)
		return document{roots: []*node{root}}, err
	}
	d := document{lines: bytes.Split(input, []byte("\n"))}
	for i, line := range d.lines {
		if len(bytes.Trim(line, jsonSpace)) == 0 {
			continue
		}
		root, err := parse(line)
		var syntax *syntaxError
		if errors.As(err, &syntax) {
			return d, fmt.Errorf("line %d is not one valid JSON value (at byte %d of the line)", i+1, syntax.offset)
		}
		if err != nil {
			return d, fmt.Errorf("line %d: %w", i+1, err)
		}
		root.line = i + 1
		d.roots, d.at = append(d.roots, root), append(d.at, i)
	}
	return d, nil
}

// render writes one value indented, or the lines in their order: blank ones as
// they were, each value compactly with the line ending it had.
func (d document) render() ([]byte, error) {
	if d.lines == nil {
		return d.roots[0].render(jsontext.WithIndent("  "))
	}
	for i, root := range d.roots {
		out, err := root.render()
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", d.at[i]+1, err)
		}
		out = bytes.TrimSuffix(out, []byte("\n"))
		if bytes.HasSuffix(d.lines[d.at[i]], []byte("\r")) {
			out = append(out, '\r')
		}
		d.lines[d.at[i]] = out
	}
	return bytes.Join(d.lines, []byte("\n")), nil
}
