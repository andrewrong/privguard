package privguard

import (
	"slices"
	"strings"
	"unicode"

	"github.com/andrewrong/privguard/internal/gitleaks"
)

// A private key goes over lines of which only the first has a shape a rule
// knows. The functions that hide text find the others from the whole of it.

// lineHits are the matches to hide in each line of a text of no file: those of
// the line by itself and the parts of a private key that goes over it.
func (sc *Scanner) lineHits(lines []string) [][]hit {
	out := keySpans(lines)
	onCurl := false
	for i, line := range lines {
		hs := sc.within(onCurl).hits(line)
		onCurl = gitleaks.GoesOnCurl(line, onCurl)
		if len(out[i]) > 0 {
			hs = mergeHits(append(hs, out[i]...))
		}
		out[i] = hs
	}
	return out
}

type keyMarker struct {
	line, s, e int
	begin      bool
}

func keyMarkers(lines []string) []keyMarker {
	var out []keyMarker
	for i, l := range lines {
		if !strings.Contains(l, "----") {
			continue
		}
		for _, m := range keyMarkerRE.FindAllStringSubmatchIndex(l, -1) {
			out = append(out, keyMarker{line: i, s: m[0], e: m[1], begin: strings.EqualFold(l[m[2]:m[3]], "BEGIN")})
		}
	}
	return out
}

// keyText is a text with the spans of its private keys.
type keyText struct {
	lines []string
	spans [][]hit
}

// keySpans are the parts of each line that belong to a private key.
func keySpans(lines []string) [][]hit {
	t := keyText{lines: lines, spans: make([][]hit, len(lines))}
	marks := keyMarkers(lines)
	for i := 0; i < len(marks); i++ {
		switch m := marks[i]; {
		case !m.begin:
			after := 0 // what a marker in front has judged is not read again
			if i > 0 && marks[i-1].line == m.line {
				after = marks[i-1].e
			}
			t.cut(m, after)
		case i+1 < len(marks) && !marks[i+1].begin:
			i++
			t.block(m, marks[i])
		default:
			var next *keyMarker
			if i+1 < len(marks) {
				next = &marks[i+1]
			}
			t.open(m, next)
		}
	}
	return t.spans
}

// add marks [s,e) of a line as a part of a key, without the white space around
// it: an empty line stays as it is.
func (t keyText) add(line, s, e int) {
	part := t.lines[line][s:e]
	s += len(part) - len(strings.TrimLeftFunc(part, unicode.IsSpace))
	e -= len(part) - len(strings.TrimRightFunc(part, unicode.IsSpace))
	if s < e {
		t.spans[line] = append(t.spans[line], hit{rule: RuleSecrets, kind: keyKind, secret: true, s: s, e: e})
	}
}

// block marks a key from its first line begin to its last one end.
func (t keyText) block(begin, end keyMarker) {
	if begin.line == end.line {
		// A word or a placeholder between the two is no key.
		if keyBody(t.lines[begin.line][begin.e:end.s]) {
			t.add(begin.line, begin.s, end.e)
		}
		return
	}
	t.add(begin.line, begin.s, len(t.lines[begin.line]))
	for i := begin.line + 1; i < end.line; i++ {
		t.add(i, 0, len(t.lines[i]))
	}
	t.add(end.line, 0, end.e)
}

// cut marks the rest of a key whose first line was cut off: the lines of a
// body in front of the last line end, from the offset after of its line on.
func (t keyText) cut(end keyMarker, after int) {
	head := t.lines[end.line][after:end.s]
	from := bodyTail(head)
	found := from < len(head)
	if after == 0 && strings.TrimSpace(head[:from]) == "" {
		for i := end.line - 1; i >= 0 && t.spans[i] == nil && bodyLine(t.lines[i]); i-- {
			t.add(i, 0, len(t.lines[i]))
			found = found || t.spans[i] != nil
		}
	}
	if found {
		t.add(end.line, after+from, end.e)
	}
}

// open marks a key that has no last line: what follows its first one and reads
// as its body, up to the first other text or the next marker.
func (t keyText) open(begin keyMarker, next *keyMarker) {
	line := t.lines[begin.line]
	stop := len(line)
	if next != nil && next.line == begin.line {
		stop = next.s
	}
	n, _ := keyRun(line[begin.e:stop])
	t.add(begin.line, begin.s, begin.e+n)
	if begin.e+n < len(line) {
		return
	}
	for i := begin.line + 1; i < len(t.lines) && (next == nil || i < next.line) && bodyLine(t.lines[i]); i++ {
		t.add(i, 0, len(t.lines[i]))
	}
}

// bodyLine reports a line that holds nothing but the body of a key, headers
// and empty lines included.
func bodyLine(line string) bool {
	n, _ := keyRun(line)
	return n == len(line)
}

// bodyTail is where the part of s starts that is the body of a key up to its
// end; len(s) when s does not end in one.
func bodyTail(s string) int {
	from, start := 0, 0
	for i := 0; i <= len(s); i++ {
		next := i // where the text behind the line break at i starts
		if i < len(s) {
			for next < len(s) && s[next] == '\\' {
				next++
			}
			if next == i {
				continue
			}
			if next == len(s) || strings.IndexByte("rn", s[next]) < 0 {
				i = next - 1 // backslashes that break nothing, read once
				continue
			}
			next++
		}
		if part := s[start:i]; !bodyLine(part) {
			// A long run at the end of other text is a piece of the body.
			tail := i
			for tail > start && isBase64(s[tail-1]) {
				tail--
			}
			from = i
			if i-tail >= longRun {
				from = tail
			}
		}
		start = next
		i = max(i, next-1)
	}
	return from
}

// longRun is a run of base64 that is no ordinary word.
const longRun = 16

// keyHeader reports the names of the header lines of a key.
func keyHeader(name string) bool {
	low := strings.ToLower(name)
	return strings.HasPrefix(low, "x-") || slices.Contains([]string{"proc-type", "dek-info", "version", "comment",
		"messageid", "charset", "subject", "content-domain", "mic-info", "key-info",
		"originator-id-asymmetric", "recipient-id-asymmetric"}, low)
}

func isBase64(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || isDigit(c) || c == '+' || c == '/' || c == '='
}

// keyRun is how much of s, from its start, is the body of a key: base64,
// headers, white space and line breaks written as a backslash and a letter. n
// is the number of those bytes, base64 that of the base64 among them. It reads
// s once.
func keyRun(s string) (n, base64 int) {
	for n < len(s) {
		c := s[n]
		if c == ' ' || c == '\t' || c == '\r' {
			n++
			continue
		}
		if c == '\\' {
			i := n
			for i < len(s) && s[i] == '\\' {
				i++
			}
			if i < len(s) && strings.IndexByte("rnt", s[i]) >= 0 {
				n = i + 1
				continue
			}
		}
		if end := headerEnd(s, n); end > n {
			n = end
			continue
		}
		end, count := base64Run(s, n)
		if count == 0 {
			break
		}
		n, base64 = end, base64+count
	}
	return n, base64
}

// headerEnd is where the header that starts at i ends: at a line break, written
// or not; i when none starts there.
func headerEnd(s string, i int) int {
	colon := i
	for colon < len(s) && (s[colon] == '-' || s[colon] >= 'a' && s[colon] <= 'z' || s[colon] >= 'A' && s[colon] <= 'Z') {
		colon++
	}
	if colon >= len(s) || s[colon] != ':' || !keyHeader(s[i:colon]) {
		return i
	}
	end := colon
	for end < len(s) && s[end] != '\r' && !(s[end] == '\\' && end+1 < len(s) && strings.IndexByte("rn\\", s[end+1]) >= 0) {
		end++
	}
	return end
}

// base64Run is the run of base64 at i, a slash written as "\/" included: where
// it ends and how long it is. A short run that reads as a word counts as none.
func base64Run(s string, i int) (end, count int) {
	var inner, lower, sign bool
	for end = i; end < len(s); end++ {
		c := s[end]
		if c == '\\' && end+1 < len(s) && s[end+1] == '/' {
			end++
			c = '/'
		} else if !isBase64(c) {
			break
		}
		inner = inner || count > 0 && c >= 'A' && c <= 'Z'
		lower = lower || c >= 'a' && c <= 'z'
		sign = sign || isDigit(c) || c == '+' || c == '/' || c == '='
		count++
	}
	if count < longRun && !sign && !(inner && lower) {
		return i, 0
	}
	return end, count
}

// keyBody reports whether between, what stands between the two ends of a key
// written in one line, is key material.
func keyBody(between string) bool {
	if n, base64 := keyRun(between); n == len(between) && base64 >= minKeyBody {
		return true
	}
	body := between
	for _, esc := range []string{`\r`, `\n`} {
		body = strings.ReplaceAll(body, esc, "")
	}
	body = strings.Join(strings.Fields(body), "")
	if len(body) < minKeyBody {
		return false
	}
	for i := 0; i < len(body); i++ {
		if !isBase64(body[i]) {
			return false
		}
	}
	return true
}
