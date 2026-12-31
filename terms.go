package privguard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// Placeholder replaces a line that holds something the owner must not see in
// a message. It is owner-facing text, so it is Chinese.
const Placeholder = "[该行含敏感内容，已隐去]"

// maxTermsFile bounds the terms file; a list longer than this is a mistake.
const maxTermsFile = 1 << 20

// unseen removes the characters of zero width that an editor does not show; a
// word holding one would match no text.
var unseen = strings.NewReplacer("\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "")

// trailingComment is a comment behind a word: white space, the full-width
// space included, then "#" and the rest of the line.
var trailingComment = regexp.MustCompile(`[\s\v\p{Z}\x{85}]+#.*$`)

// lineEnds makes CRLF and a lone CR a line feed.
var lineEnds = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// ErrTermsNotUTF8 is in the error for a terms file that is not UTF-8 text:
// UTF-16, GBK and Latin-1 among them.
var ErrTermsNotUTF8 = errors.New("not UTF-8")

// LoadTerms reads the project-local sensitive-terms list:
// one term or phrase per line (LF, CRLF or CR), blank lines and lines starting
// with # ignored, as is what follows white space and a # behind a word. Characters of zero width, the byte order mark among them, are
// removed.
// A missing file is an empty list, not an error. A file that is not UTF-8, or
// holds a NUL byte as UTF-16 does, is ErrTermsNotUTF8. The terms are owner data;
// nothing here logs or returns them in an error.
func LoadTerms(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("privguard: read terms file: %w", scrubPathErr(err))
	}
	if len(raw) > maxTermsFile {
		return nil, fmt.Errorf("privguard: terms file is over %d bytes", maxTermsFile)
	}
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, fmt.Errorf("privguard: terms file %s is %w", termsName(path), ErrTermsNotUTF8)
	}
	var out []string
	// The byte order mark is one of the characters unseen removes.
	for _, line := range strings.Split(lineEnds.Replace(unseen.Replace(string(raw))), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, trailingComment.ReplaceAllString(line, ""))
	}
	return out, nil
}

// termsName is what an error calls the terms file at path: its name, under
// "words/" in a config directory. The directories above are never said.
func termsName(path string) string {
	if filepath.Base(filepath.Dir(path)) == "words" {
		return "words/" + filepath.Base(path)
	}
	return filepath.Base(path)
}

func scrubPathErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// LineRedactor replaces whole lines. A line is replaced when the P2 text
// rules or one of the owner's terms match it.
type LineRedactor struct{ sc *Scanner }

// NewLineRedactor compiles the default P2 rules plus terms (matched
// case-insensitively as whole words) and the exact own secrets, if any.
func NewLineRedactor(terms []string, own ...string) (*LineRedactor, error) {
	sc, err := New(Config{Literals: terms, OwnSecrets: own})
	if err != nil {
		return nil, err
	}
	return &LineRedactor{sc: sc}, nil
}

// Redact returns text with every hit line replaced by Placeholder, and the
// number of lines replaced. It never returns or logs the matched text. A nil
// receiver changes nothing.
func (r *LineRedactor) Redact(text string) (string, int) {
	if r == nil {
		return text, 0
	}
	lines := strings.Split(text, "\n")
	n := 0
	onCurl := false
	for i, line := range lines {
		on := onCurl
		onCurl = gitleaks.GoesOnCurl(line, on)
		if len(r.sc.within(on).hits(line)) > 0 {
			lines[i] = Placeholder
			n++
		}
	}
	return strings.Join(lines, "\n"), n
}
