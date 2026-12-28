package review

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// causes is what privguard says for each kind of reason why a part was left
// out.
var causes = map[string]string{
	"command": "the model command failed on it",
	"answer":  "the model's answer about it could not be used",
	"entry":   "the model named places or codes that do not exist",
}

// causeOf is the kind of the reason err, of a call that went badly.
func causeOf(err error) string {
	switch {
	case errors.Is(err, errUnusable):
		return "answer"
	case errors.Is(err, errEntry):
		return "entry"
	}
	return "command"
}

// Unreviewed is a part of a file or commit message that the model was given,
// down to the smallest piece, without ever answering well.
type Unreviewed struct {
	// ID is made of the path and the lines, so it stays when they move.
	ID string `json:"id"`
	// File is the path, or WithheldName; "" for a commit message.
	File   string `json:"file,omitempty"`
	Line   int    `json:"line"` // the first, in Commit
	End    int    `json:"end"`  // the last
	Commit string `json:"commit"`
	Cause  string `json:"cause"` // a key of causes
}

// String names the place, the reason and what to do.
func (u Unreviewed) String() string {
	return fmt.Sprintf("%s: %s; running again will not change that: look at it yourself, then review dismiss %s",
		u.Place(), causes[u.Cause], u.ID)
}

// Place is the part, from its first line to its last.
func (u Unreviewed) Place() string {
	return fmt.Sprintf("%s-%d", place(u.File, u.Commit, u.Line), u.End)
}

// leaveOut remembers the parts b asks about, one for each block, as left out
// because of cause. A part that is known stays as it is, and a dismissed one is
// left out of the list.
func (s *store) leaveOut(b Batch, cause string) {
	rows := b.newLines()
	for len(rows) > 0 {
		block, end := rows[0].block, 1
		for end < len(rows) && rows[end].block == block {
			end++
		}
		// No path holds a zero byte: no finding has the ID of a part.
		text := []string{"\x00unreviewed", block.path}
		for _, r := range rows[:end] {
			text = append(text, r.line.raw)
		}
		mac := hmac.New(sha256.New, s.key)
		mac.Write([]byte(strings.Join(text, "\x00")))
		u := Unreviewed{ID: hex.EncodeToString(mac.Sum(nil))[:idLength], File: block.Name,
			Line: rows[0].line.Number, End: rows[end-1].line.Number, Commit: block.Commit, Cause: cause}
		rows = rows[end:]
		if !slices.Contains(s.Dismissed, u.ID) && !slices.ContainsFunc(s.Unreviewed, func(k Unreviewed) bool { return k.ID == u.ID }) {
			s.Unreviewed = append(s.Unreviewed, u)
		}
	}
}
