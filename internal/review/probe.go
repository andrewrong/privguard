package review

import (
	"context"
	"fmt"
	"strings"
)

// The material that shows whether the model works at all, before anything is
// read in parts or left out because of it. It is invented and always the same.
var probeLines = []string{"water the plants of the invented garden", "rake the leaves", "close the gate"}

// probeBatch is the batch of the built-in material.
func probeBatch() Batch {
	block := &Block{Number: 1, Commit: strings.Repeat("0", 40), Name: "example.txt"}
	for i, text := range probeLines {
		block.Lines = append(block.Lines, Line{Number: i + 1, Text: text})
	}
	b := Batch{rows: []row{{block: block}}}
	for i := range block.Lines {
		b.rows = append(b.rows, row{block: block, line: &block.Lines[i]})
	}
	b.Text = b.render()
	return b
}

// probe asks about the built-in material, once in a run. The call does not
// count against the limit. An error means that the model or its configuration
// is at fault.
func (r *run) probe(ctx context.Context) error {
	if r.probed {
		return nil
	}
	b := probeBatch()
	answer, err := r.opt.Ask(ctx, b.prompt())
	if err == nil {
		_, err = b.parseAnswer(answer)
	}
	if err != nil {
		return fmt.Errorf("the model does not answer well about built-in material either: %w", err)
	}
	r.probed = true
	return nil
}
