package privguard

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/encoding/htmlindex"
)

// Commits and annotated tags are read as the objects git stores, not as git
// prints them, so that no byte of one goes unjudged.

// signedText is text beside the base64 of its signature block. Both keep the
// line numbers of the whole: a line that is in one is empty in the other.
type signedText struct{ text, signature string }

var (
	signatureRE = regexp.MustCompile(`^-----(BEGIN|END) (PGP SIGNATURE|PGP MESSAGE|SSH SIGNATURE|SIGNED MESSAGE)-----$`)
	base64RE    = regexp.MustCompile(`^(?:[A-Za-z0-9+/]+={0,2}|=[A-Za-z0-9+/]{4})$`)
)

// splitSignature takes the base64 lines of the last complete signature block
// of lines out of them. Everything else stays text: what a block without an
// end holds, what follows one, and a line of a block that is no base64.
func splitSignature(lines []string) (text, signature []string) {
	text, signature = slices.Clone(lines), make([]string, len(lines))
	label, begin, from, to := "", 0, 0, 0
	for i, l := range lines {
		m := signatureRE.FindStringSubmatch(l)
		switch {
		case m == nil:
		case m[1] == "BEGIN":
			label, begin = m[2], i
		case m[2] == label:
			label, from, to = "", begin, i
		}
	}
	for i := from + 1; i < to; i++ {
		if base64RE.MatchString(lines[i]) {
			text[i], signature[i] = "", lines[i]
		}
	}
	return text, signature
}

// header is one header of an object with the lines that continue it, their
// leading space removed. line is that of the key in the object, from 0.
type header struct {
	key    string
	values []string
	line   int
}

// splitObject reads the headers of a commit or tag; rest is what follows the
// empty line after them.
func splitObject(raw string) (headers []header, lines int, rest string, ok bool) {
	head, rest, _ := strings.Cut(raw, "\n\n")
	all := strings.Split(strings.TrimSuffix(head, "\n"), "\n")
	for i, l := range all {
		if more, continues := strings.CutPrefix(l, " "); continues {
			if len(headers) == 0 {
				return nil, 0, "", false
			}
			h := &headers[len(headers)-1]
			h.values = append(h.values, more)
			continue
		}
		key, value, _ := strings.Cut(l, " ")
		headers = append(headers, header{key: key, values: []string{value}, line: i})
	}
	return headers, len(all), rest, true
}

// headerText collects the lines of the headers that are judged as text.
type headerText struct{ text, signature []string }

func newHeaderText(lines int) headerText {
	return headerText{make([]string, lines), make([]string, lines)}
}

// add takes h as it stands, the signature of a signed one apart.
func (t headerText) add(h header) {
	text, signature := h.values, []string(nil)
	if h.key == "gpgsig" || h.key == "gpgsig-sha256" || h.key == "mergetag" {
		text, signature = splitSignature(h.values)
	}
	copy(t.text[h.line:], text)
	copy(t.signature[h.line:], signature)
	t.text[h.line] = h.key + " " + text[0]
}

func (t headerText) joined() signedText {
	return signedText{strings.Join(t.text, "\n"), strings.Join(t.signature, "\n")}
}

// single is the value of a header of one line, "" for a longer one.
func (h header) single() string {
	if len(h.values) != 1 {
		return ""
	}
	return h.values[0]
}

// dateRE is a timestamp and time zone. A longer run of digits may be a phone or
// account number, so it is judged as text.
var dateRE = regexp.MustCompile(`^ \d{1,10} [+-]\d{4}$`)

// identity reads "name <email> time zone". after is what follows the address
// when it is not a date.
func identity(value string) (name, email, after string, ok bool) {
	name, rest, ok := strings.Cut(value, "<")
	if !ok {
		return "", "", "", false
	}
	email, after, ok = strings.Cut(rest, ">")
	if dateRE.MatchString(after) {
		after = ""
	}
	return strings.TrimSpace(name), email, after, ok
}

// parseCommit reads the commit object id. Its errors quote nothing of it.
func parseCommit(id, raw string) (Commit, error) {
	bad := func(why string) (Commit, error) {
		return Commit{}, fmt.Errorf("privguard: commit %s %s, so it is not checked", shortID(id), why)
	}
	headers, lines, message, ok := splitObject(raw)
	if !ok || headers[0].key != "tree" {
		return bad("cannot be parsed")
	}
	c := Commit{ID: id, Message: commitMessage(message)}
	judged := newHeaderText(lines)
	seen, encoding := map[string]bool{}, ""
	for _, h := range headers {
		first := !seen[h.key]
		seen[h.key] = true
		switch {
		case (h.key == "tree" || h.key == "parent") && objectID(h.single()):
		case (h.key == "author" || h.key == "committer") && first:
			name, email, after, ok := identity(h.single())
			if !ok {
				return bad("has an identity that cannot be parsed")
			}
			if h.key == "author" {
				c.AuthorName, c.AuthorEmail = name, email
			} else {
				c.CommitterName, c.CommitterEmail = name, email
			}
			judged.text[h.line] = after
		default:
			if h.key == "encoding" && first {
				// git converts by the first line of a longer one.
				if len(h.values) > 1 {
					return bad("has an encoding header of several lines")
				}
				encoding = h.single()
			}
			judged.add(h)
		}
	}
	if !seen["author"] || !seen["committer"] {
		return bad("lacks an author or a committer")
	}
	c.headers = judged.joined()
	if !c.decode(encoding) {
		return bad("names an encoding that is not known")
	}
	return c, nil
}

// commitMessage is message as "git log --format=%B" starts and ends it.
func commitMessage(message string) string {
	for {
		line, rest, more := strings.Cut(message, "\n")
		if !more || strings.Trim(line, " \t\r") != "" {
			return strings.TrimRight(message, "\n")
		}
		message = rest
	}
}

// decode turns names, addresses and message of c from encoding into UTF-8,
// keeping them as written beside. False: the encoding is not known.
func (c *Commit) decode(encoding string) bool {
	if encoding == "" {
		return true
	}
	enc, err := htmlindex.Get(encoding)
	if err != nil {
		return false
	}
	switch name, err := htmlindex.Name(enc); {
	case err != nil || name == "replacement":
		return false
	case name == "utf-8":
		return true
	}
	written := *c
	c.written = &written
	for _, s := range []*string{&c.AuthorName, &c.AuthorEmail, &c.CommitterName, &c.CommitterEmail, &c.Message} {
		decoded, err := enc.NewDecoder().String(*s)
		if err != nil {
			return false
		}
		*s = decoded
	}
	return true
}

// readCommits reads the commit objects ids through one git process. Every one
// has to be there, be a commit of at most MaxFileBytes and parse: what was not
// read is not clean.
func readCommits(ctx context.Context, dir string, ids []string) ([]Commit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	refs := make([]blobRef, len(ids))
	for i, id := range ids {
		refs[i] = blobRef{sha: id}
	}
	var out []Commit
	var bad error
	err := readObjects(ctx, dir, "commit", refs, func(b blobRef, content []byte, tooBig bool) {
		var c Commit
		var err error
		if tooBig {
			err = fmt.Errorf("privguard: commit %s is too large, so it is not checked", shortID(b.sha))
		} else {
			c, err = parseCommit(b.sha, string(content))
		}
		if bad == nil {
			bad = err
		}
		out = append(out, c)
	})
	if err != nil {
		return nil, fmt.Errorf("read the commits: %w", err)
	}
	if bad != nil {
		return nil, bad
	}
	return out, nil
}

// blankControls reads every control character but a tab and a line end as a
// space.
func blankControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\r' && r != '\t' && unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// scanObject applies the text rules to text of a commit or tag. Most secret
// rules want a space or the end of the line after a token, so a text with
// control characters is read a second time with those as spaces.
func (sc *Scanner) scanObject(name, text string) []Finding {
	found := sc.ScanText(name, text)
	if blanked := blankControls(text); blanked != text {
		found = addNew(found, sc.ScanText(name, blanked))
	}
	return found
}

// scanSigned is scanObject for text that holds a signature, whose base64 is
// searched as the bytes of a binary asset are. No marker counts.
func (sc *Scanner) scanSigned(name string, t signedText) []Finding {
	strict := sc.Strict()
	return append(strict.scanObject(name, t.text), strict.scanAsset("", name, []byte(t.signature))...)
}
