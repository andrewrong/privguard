package review

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/andrewrong/privguard"
)

// DefaultMaxPromptBytes limits the prompt of one call when nothing else does.
const DefaultMaxPromptBytes = 200_000

// Passage is a text for ReadPassages: a file, or with no Name a commit message.
type Passage struct {
	Name  string
	Lines []string
}

// PassageRequest says what ReadPassages reads and how.
type PassageRequest struct {
	Passages []Passage
	Terms    []string // the owner's words lists
	// Vault finds real values (see privguard.LoadVault); nil finds none.
	Vault          privguard.ValueFinder
	MaxPromptBytes int
	// Ask is Options.Ask.
	Ask func(ctx context.Context, prompt string) ([]byte, error)
}

// PassageLine is what came of one line of a passage.
type PassageLine struct {
	// Withheld: a rule matches the line, which was not sent.
	Withheld bool
	// Answered: the batch of the line got a usable answer.
	Answered bool
	// Code is the code of the answer for the line; "" when it was not named.
	Code string
}

// PassageReading is what ReadPassages ends with.
type PassageReading struct {
	// Lines are, for each passage, its lines in their order.
	Lines [][]PassageLine
	// Batches counts the calls, Failures says why each that has no usable
	// answer has none.
	Batches  int
	Failures []error
	// Prompt is a short hash of the fixed instructions of the prompt.
	Prompt string
}

// ReadPassages gives passages to the model as the daily review gives it the
// files of a whole tree: the lines a rule matches are withheld, and the prompt,
// the batches and the reading of the answer are those of Run. Each batch is
// asked once: nothing is tried again, and nothing of a batch with a bad answer
// counts. An error means that the reading could not be done at all.
func ReadPassages(ctx context.Context, req PassageRequest) (PassageReading, error) {
	sum := sha256.Sum256([]byte(instructions))
	out := PassageReading{Lines: make([][]PassageLine, len(req.Passages)), Prompt: fmt.Sprintf("%x", sum[:6])}
	limit, err := materialLimit(req.MaxPromptBytes)
	if err != nil {
		return out, err
	}
	sc, err := newScanner(req.Terms, req.Vault)
	if err != nil {
		return out, err
	}
	// There is no commit: the headings name one of zeros, as the probe does.
	commit := strings.Repeat("0", 40)
	m := &Material{End: Position{Done: commit}}
	for i, p := range req.Passages {
		text := privguard.CommittedText{Commit: commit, Path: p.Name}
		for n, line := range p.Lines {
			text.Lines = append(text.Lines, privguard.CommittedLine{Number: n + 1, Text: line})
		}
		m.addBlock(sc, privguard.ContextText{CommittedText: text}, 0)
		out.Lines[i] = make([]PassageLine, len(p.Lines))
		for n, line := range m.Blocks[i].Lines {
			out.Lines[i][n].Withheld = line.Text == WithheldLine
		}
	}
	batches, err := m.Batches(limit)
	if err != nil {
		return out, err
	}
	for _, b := range batches {
		for _, at := range b.Unread {
			out.Failures = append(out.Failures, fmt.Errorf("line %d of block %d is too long for one call", at.Line, at.Block))
		}
		if b.Text == "" {
			continue
		}
		if err := b.check(sc); err != nil {
			return out, err
		}
		out.Batches++
		found, err := askOnce(ctx, req, b)
		if errors.Is(err, ErrCannotStart) {
			return out, err
		}
		if err != nil {
			out.Failures = append(out.Failures, fmt.Errorf("batch %d: %w", out.Batches, err))
			continue
		}
		for _, r := range b.newLines() {
			out.Lines[r.block.Number-1][r.line.Number-1].Answered = true
		}
		for _, f := range found {
			out.Lines[f.block.Number-1][f.line.Number-1].Code = f.code
		}
	}
	return out, ctx.Err()
}

// askOnce is what the model names in b.
func askOnce(ctx context.Context, req PassageRequest, b Batch) ([]suspicion, error) {
	answer, err := req.Ask(ctx, b.prompt())
	if err != nil {
		return nil, err
	}
	return b.parseAnswer(answer)
}
