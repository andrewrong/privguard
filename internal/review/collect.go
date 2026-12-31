package review

import (
	"context"
	"errors"
	"fmt"

	"github.com/andrewrong/privguard"
)

// Collect reads what is committed and was not read yet. An unfinished reading
// goes on up to the same commit as before; what was committed since then is for
// the next one. When a commit of the position is not there any more, the
// reading starts over.
func Collect(ctx context.Context, req Request) (*Material, error) {
	start, err := startOf(ctx, req)
	if err != nil {
		return nil, err
	}
	texts, err := textsFrom(ctx, req, start)
	if err != nil {
		return nil, err
	}
	sc, err := newScanner(req.Terms, req.Vault)
	if err != nil {
		return nil, err
	}
	own, err := originAddress(ctx, req.Dir)
	if err != nil {
		return nil, err
	}
	if sc.Withheld(oneText(ownerWord))[0] {
		own = address{} // the last check would refuse every line with the word
	}
	m := &Material{End: Position{Done: start.Target}, start: start, own: own}
	unread := map[string]bool{}
	for _, t := range texts {
		switch {
		case t.Unread == "":
			mark, err := verify(ctx, sc, req.Dir, t.Commit, t.Path)
			if err != nil {
				return nil, err
			}
			m.addBlock(sc, t, req.ContextLines)
			m.Blocks[len(m.Blocks)-1].mark = mark
		case !unread[t.Path]:
			unread[t.Path] = true
			m.addUnread(t.Unread, shownName(sc, t.Path))
		}
	}
	if !m.has(start) {
		return nil, fmt.Errorf("review: the position (block %d, line %d) is outside the material", start.Block, start.Line)
	}
	return m, nil
}

// textsFrom is the text to read from start: the whole tree, or what was added.
func textsFrom(ctx context.Context, req Request, start Position) ([]privguard.ContextText, error) {
	if start.Done != "" {
		return privguard.AddedTextsWithContext(ctx, req.Dir, start.Done, start.Target, req.ContextLines)
	}
	texts, err := privguard.TreeTexts(ctx, req.Dir, start.Target)
	if err != nil {
		return nil, err
	}
	var out []privguard.ContextText
	for _, t := range texts {
		out = append(out, privguard.ContextText{CommittedText: t})
	}
	return out, nil
}

// newScanner finds what must be withheld.
func newScanner(terms []string, known privguard.ValueFinder) (*privguard.Scanner, error) {
	return privguard.New(privguard.Config{Literals: terms, NoMarkers: true, Vault: known})
}

// startOf is the position to read from, its commits looked up. Done is "" for
// a whole tree; Target is always set.
func startOf(ctx context.Context, req Request) (Position, error) {
	head, ok, err := privguard.CommitID(ctx, req.Dir, "HEAD")
	if err != nil {
		return Position{}, err
	}
	if !ok {
		return Position{}, errors.New("review: the repository has no commit")
	}
	from := req.From
	if req.Full {
		return Position{Target: head}, nil
	}
	if from.Done != "" {
		if from.Done, ok, err = privguard.CommitID(ctx, req.Dir, from.Done); err != nil {
			return Position{}, err
		}
		if !ok {
			return Position{Target: head}, nil
		}
	}
	if from.Target != "" {
		if from.Target, ok, err = privguard.CommitID(ctx, req.Dir, from.Target); err != nil {
			return Position{}, err
		}
		if ok {
			return from, nil
		}
	}
	return Position{Done: from.Done, Target: head}, nil
}

// has reports whether p is the place of a line of m, or its very beginning.
func (m *Material) has(p Position) bool {
	if p.Block == 0 && p.Line == 0 {
		return true
	}
	return p.Block >= 0 && p.Block < len(m.Blocks) && p.Line >= 0 && p.Line < len(m.Blocks[p.Block].Lines)
}

// addBlock appends t without the lines sc matches. A block of added lines has
// up to radius lines of context around them, from which they are taken too.
// The other lines hold ownerWord for the account of the own address.
func (m *Material) addBlock(sc *privguard.Scanner, t privguard.ContextText, radius int) {
	b := Block{Number: len(m.Blocks) + 1, Commit: t.Commit, Message: t.Path == "", Name: shownName(sc, t.Path), path: t.Path}
	b.Lines = linesOf(t.Lines, sc.Withheld(t.CommittedText), m.own)
	if m.start.Done != "" && !b.Message {
		b.radius = radius
		around := privguard.CommittedText{Commit: t.Commit, Path: t.Path, Lines: t.Context}
		b.around = linesOf(around.Lines, sc.Withheld(around), m.own)
	}
	m.Blocks = append(m.Blocks, b)
}

// linesOf are lines as a block holds them, the withheld ones without text. The
// rules judged them as they are, before the own address is hidden.
func linesOf(lines []privguard.CommittedLine, withheld []bool, own address) []Line {
	var out []Line
	for i, l := range lines {
		line := Line{Number: l.Number, Text: own.hide(l.Text), raw: l.Text}
		if withheld[i] {
			line.Text = WithheldLine
		}
		out = append(out, line)
	}
	return out
}

// addUnread names a file that is not read, for the reason why.
func (m *Material) addUnread(why, name string) {
	if why == privguard.UnreadBinary {
		m.Binary = append(m.Binary, name)
		return
	}
	m.TooLarge = append(m.TooLarge, name)
}

// shownName is path, or WithheldName when a rule matches it.
func shownName(sc *privguard.Scanner, path string) string {
	if sc.Withheld(oneText(path))[0] {
		return WithheldName
	}
	return path
}

// oneText is line as a text of its own, for the rules.
func oneText(line string) privguard.CommittedText {
	return privguard.CommittedText{Lines: []privguard.CommittedLine{{Number: 1, Text: line}}}
}
