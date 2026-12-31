package privguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/andrewrong/privguard/internal/escape"
	"github.com/andrewrong/privguard/internal/findall"
	"github.com/andrewrong/privguard/internal/gitleaks"
)

// Rule ids: secrets, identity, files, commit metadata.
const (
	RuleSecrets  = "P1"
	RuleIdentity = "P2"
	RuleFiles    = "P3"
	RuleCommit   = "P4"
)

// Finding is one problem. It never carries the matched text.
type Finding struct {
	Rule  string        // P1..P4
	Kind  string        // e.g. "abs-path", "email", "token", "binary"
	File  string        // name given to Scan
	Line  int           // 1-based; 0 when the finding is about the whole file
	Image ApprovedImage // Set on an image refusal the owner can approve
	// allowed: a marker exempts the match; only Judge reports such a one.
	allowed bool
}

func (f Finding) String() string {
	if f.Line == 0 {
		return fmt.Sprintf("%s: %s [%s]", f.File, f.Kind, f.Rule)
	}
	return fmt.Sprintf("%s:%d: %s [%s]", f.File, f.Line, f.Kind, f.Rule)
}

// Config holds the values a project or its owner supplies.
type Config struct {
	// Literals are owner-specific strings (user name, host names) matched
	// case-insensitively as whole words; where a word may begin and end depends
	// on what it is written with (see docs/design.md).
	Literals []string
	// ExtraPatterns are project-declared regular expressions (business
	// account shapes, chat id shapes).
	ExtraPatterns []string
	// AllowReasons are the registered reason ids a "privguard:allow <id>"
	// marker may use. Empty means no marker is honoured.
	AllowReasons []string
	// NoMarkers ignores every inline allow marker (privguard:allow and
	// gitleaks:allow): the strictness of a public repository.
	NoMarkers bool
	// Fingerprints exempt one specific secret match: "<kind>:<sha256 hex of
	// the match>". Never a path.
	Fingerprints []string
	// Approved are the image versions the owner approved.
	Approved []ApprovedImage
	// SecretsOnly keeps only the secret rules (tokens, private keys, URL
	// credentials) and ignores Literals and ExtraPatterns: the check for text
	// that stays private to the person who runs the tool.
	SecretsOnly bool
	// OwnSecrets are secret values the caller holds (tokens, keys). Each is
	// matched exactly wherever it appears and always blocks, whatever its
	// shape. They live in memory only and are never printed. A value
	// shorter than minOwnSecret is ignored: it would match ordinary words.
	OwnSecrets []string
	// Vault finds real values (see LoadVault); nil finds none. A hit is of the
	// kind "real-data", and no inline marker exempts it. SecretsOnly ignores
	// it.
	Vault ValueFinder
}

// minOwnSecret is the shortest own secret that is matched.
const minOwnSecret = 8

// genericKind is the kind of an advisory finding.
const genericKind = "generic-secret"

// ownKind is the kind of an own-secret finding.
const ownKind = "own-secret"

// keyKind is the kind of a private key.
const keyKind = "private-key"

// pathKind is the kind of a local path.
const pathKind = "abs-path"

type rule struct {
	rule string // P1 or P2
	kind string
	re   *regexp.Regexp
	// pre is a necessary condition for re to match; nil means always.
	pre func(string) bool
	// files: the rule judges only lines of a file whose path it accepts; nil:
	// every text, one of no file included.
	files  func(path string) bool
	secret bool // true: gitleaks:allow exempts it, a "privguard:allow" reason only if markable
	// keep decides on a candidate span [s,e) of line; nil keeps all.
	keep func(line string, s, e int) bool
	// retry reports a candidate span that is rejected in a way that may hide
	// a match starting inside it; nil: none does.
	retry func(line string, s, e int) bool
	// read blanks what may be no part of a match, keeping offsets. The line is
	// then judged twice, as read gives it and as it is, and a match of either
	// reading counts. re, keep and span see the reading. nil: as it is only.
	read func(line string) string
	// published reports a match of m that is a value anyone may write. Where
	// there are two readings, a match of one that ends where such a value of
	// the other does is that value read another way, and does not count.
	published func(seen string, m []int) (s, e int, ok bool)
	// except is built once for a line with a kept candidate and drops the
	// spans it reports; nil drops none.
	except func(line string) func(s, e int) bool
	// mask blanks what a scan must not report, keeping offsets; redaction
	// matches the line as it is.
	mask func(line string) string
	// span reads the reported span from a submatch index of re and may reject
	// the match; nil reports group 1 (or the whole match).
	span func(line string, m []int) (s, e int, ok bool)
	// markable: a secret rule that judges by shape, so a registered
	// "privguard:allow" reason exempts its match, as the gitleaks marker does.
	markable bool
	long     bool // a word of the words list long enough for raw bytes, see longWord
	// needle is what a folded content holds where re matches (see candidates),
	// "" for a rule that is not a word; numeric: the content is read without
	// numberSeparators.
	needle  string
	numeric bool
	// wholeRuns: a match takes the whole run of bad bytes it cuts (badRuns).
	wholeRuns bool
}

func (r rule) may(s string) bool { return r.pre == nil || r.pre(s) }

// Scanner is a compiled Config.
type Scanner struct {
	rules    []rule
	gl       *gitleaks.Set // known-format rules
	own      []string      // exact own secrets
	reasons  map[string]bool
	noMarks  bool
	prints   map[string]bool
	approved map[ApprovedImage]bool
	vault    ValueFinder // nil: none
	// each: one finding for every match and names as they are (see Judge).
	each bool
}

// New compiles cfg.
func New(cfg Config) (*Scanner, error) {
	gl, err := gitleaks.Load()
	if err != nil {
		return nil, err
	}
	sc := &Scanner{gl: gl, reasons: map[string]bool{}, prints: map[string]bool{}, approved: map[ApprovedImage]bool{}, noMarks: cfg.NoMarkers}
	for _, o := range cfg.OwnSecrets {
		if len(o) >= minOwnSecret {
			sc.own = append(sc.own, o)
		}
	}
	for _, r := range builtinRules() {
		if r.secret || !cfg.SecretsOnly {
			sc.rules = append(sc.rules, r)
		}
	}
	if cfg.SecretsOnly {
		return sc, nil
	}
	sc.vault = cfg.Vault
	for _, lit := range cfg.Literals {
		lit = strings.TrimSpace(lit)
		if lit == "" {
			continue
		}
		if !utf8.ValidString(lit) { // its pattern would not compile
			return nil, fmt.Errorf("privguard: a literal is %w", ErrTermsNotUTF8)
		}
		sc.rules = append(sc.rules, termRule(lit))
	}
	for _, p := range cfg.ExtraPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("privguard: extra pattern: %w", err)
		}
		sc.rules = append(sc.rules, rule{rule: RuleIdentity, kind: "project-pattern", re: re})
	}
	for _, r := range cfg.AllowReasons {
		sc.reasons[r] = true
	}
	for _, f := range cfg.Fingerprints {
		sc.prints[f] = true
	}
	for _, a := range cfg.Approved {
		sc.approved[a] = true
	}
	return sc, nil
}

// Strict is sc honouring no inline allow marker, gitleaks:allow included,
// whatever its Config says. sc itself does not change.
func (sc *Scanner) Strict() *Scanner {
	cp := *sc
	cp.noMarks = true
	return &cp
}

func defaultScanner() *Scanner {
	sc, err := New(Config{})
	if err != nil {
		panic(err)
	}
	return sc
}

// Scan checks one file with the default rules: the P3 file rules, then the
// P1/P2 text rules on the content. name is used in findings and for the
// file-type rule only; it never exempts content.
func Scan(name string, content []byte) []Finding { return defaultScanner().Scan(name, content) }

// Redact replaces everything the text rules match with a [redacted:kind]
// marker, using the default (owner-independent) rules.
func Redact(text string) string { return defaultScanner().Redact(text) }

// Scan is Scan with this scanner's config.
func (sc *Scanner) Scan(name string, content []byte) []Finding {
	out := sc.checkFiles(name, content, nil)
	if searchedRaw(name, content) {
		return append(out, sc.scanAsset(name, name, content)...)
	}
	if skipsText(strings.ToLower(path.Ext(name)), content, out) {
		return out // refused; not read
	}
	return append(out, sc.scanText(name, name, string(content))...)
}

var allowMarker = regexp.MustCompile(`privguard:allow\s+([A-Za-z0-9_-]+)`)

// ScanText applies the P1/P2 text rules only (commit messages, PR text): text
// of no file, so a rule's path condition does not restrict it.
func (sc *Scanner) ScanText(name, text string) []Finding { return sc.scanText("", name, text) }

// scanText scans the text of the file at path ("" for none), reported as name.
func (sc *Scanner) scanText(path, name, text string) []Finding {
	sc = sc.matching(text)
	if len(sc.rules) == 0 && sc.gl.Empty() && len(sc.own) == 0 && sc.vault == nil {
		return nil
	}
	var out []Finding
	onCurl := false
	for i, line := range strings.Split(text, "\n") {
		out = append(out, sc.within(onCurl).scanLine(path, name, i+1, line)...)
		onCurl = gitleaks.GoesOnCurl(line, onCurl)
	}
	return out
}

// within is sc for a line that goes on a curl command, when onCurl.
func (sc *Scanner) within(onCurl bool) *Scanner {
	if !onCurl {
		return sc
	}
	cp := *sc
	cp.gl = sc.gl.OnCurl()
	return &cp
}

// matching is sc keeping only the rules that match somewhere in text, as it is
// written or decoded. No
// pattern can match across a newline (every class excludes it, and a newline
// satisfies the start and end guards), so a rule matches some line exactly
// when it matches the whole text: one pass per rule instead of one per line,
// with the same findings.
func (sc *Scanner) matching(text string) *Scanner {
	if decoded := escape.Plain(text); decoded != text {
		text += "\n" + decoded
	}
	cp := *sc
	cp.rules = nil
	for _, r := range sc.candidates(text) {
		if r.may(text) && r.re.MatchString(text) {
			cp.rules = append(cp.rules, r)
		}
	}
	cp.gl = sc.gl.WithKeywordsIn(text)
	cp.own = nil
	for _, o := range sc.own {
		if strings.Contains(text, o) {
			cp.own = append(cp.own, o)
		}
	}
	return &cp
}

// scanLine applies the text rules to one line of the file at path ("" for
// none), reported as name:lineNo.
func (sc *Scanner) scanLine(path, name string, lineNo int, line string) []Finding {
	if sc.each {
		return sc.occurrences(path, name, lineNo, line)
	}
	var out []Finding
	m := sc.marks(line)
	hs := sc.matches(path, line, true)
	if m.any() {
		// Either marker exempts the password rule's own match, before it
		// merges: what overlaps it is judged as without that rule.
		hs = slices.DeleteFunc(hs, func(h hit) bool { return h.markable })
	}
	for _, g := range mergeHits(hs) {
		refused := []hit{g}
		if sc.exempts(line, g, m) {
			// What is left of it: the paths gitleaks:allow does not pass.
			refused = slices.DeleteFunc(slices.Clone(hs), func(h hit) bool { return !g.covers(h) || sc.passes(line, g, h, m) })
		}
		for _, h := range refused {
			out = append(out, Finding{Rule: h.rule, Kind: h.kind, File: name, Line: lineNo})
		}
	}
	// Judged on their own: merged with a match that a marker exempts, a real
	// value would be exempt too.
	if len(sc.realHits(line)) > 0 {
		out = append(out, Finding{Rule: RuleIdentity, Kind: realKind, File: name, Line: lineNo})
	}
	return out
}

// marks are the inline markers of a line that count.
type marks struct{ reason, gitleaks bool }

func (m marks) any() bool { return m.reason || m.gitleaks }

func (sc *Scanner) marks(line string) marks {
	if sc.noMarks {
		return marks{}
	}
	m := allowMarker.FindStringSubmatch(line)
	return marks{reason: m != nil && sc.reasons[m[1]], gitleaks: strings.Contains(line, gitleaksAllow)}
}

// exempts reports whether a marker or a fingerprint exempts h, a merged match
// of line.
func (sc *Scanner) exempts(line string, h hit, m marks) bool {
	return m.reason && !h.secret ||
		m.gitleaks && h.secret && !h.own ||
		sc.printed(line, h)
}

// printed reports whether a fingerprint exempts h, a merged match of line.
func (sc *Scanner) printed(line string, h hit) bool {
	return h.secret && sc.prints[h.kind+":"+Fingerprint(line[h.s:h.e])]
}

// passes reports whether h, a match of line that is merged into g, is exempt.
// It is when g is, except a local path: gitleaks:allow alone, without a
// registered reason, passes none, whatever it overlaps.
func (sc *Scanner) passes(line string, g, h hit, m marks) bool {
	return sc.exempts(line, g, m) && (h.kind != pathKind || !m.gitleaks || m.reason || sc.printed(line, g))
}

// covers reports whether h lies within g.
func (g hit) covers(h hit) bool { return g.s <= h.s && h.e <= g.e }

// Redact is Redact with this scanner's config. Inline markers are ignored.
func (sc *Scanner) Redact(text string) string {
	if sc.each {
		return text
	}
	lines := strings.Split(text, "\n")
	found := sc.lineHits(lines)
	for i, line := range lines {
		hs := found[i]
		if len(hs) == 0 {
			continue
		}
		var b strings.Builder
		pos := 0
		for _, h := range hs {
			b.WriteString(line[pos:h.s])
			b.WriteString("[redacted:" + h.kind + "]")
			pos = h.e
		}
		b.WriteString(line[pos:])
		lines[i] = b.String()
	}
	return strings.Join(lines, "\n")
}

type hit struct {
	rule, kind string
	secret     bool
	own        bool // an own secret: no marker exempts it
	markable   bool // see rule.markable
	s, e       int
}

// hits are the matches to redact in a line of no file.
func (sc *Scanner) hits(line string) []hit { return sc.find("", line, false) }

// find returns the non-overlapping matches in line, sorted by start.
func (sc *Scanner) find(path, line string, scanning bool) []hit {
	return mergeHits(append(sc.matches(path, line, scanning), sc.realHits(line)...))
}

// matches is every rule's matches in line, without the real values (realHits).
// path is the file the line is from ("" for none); scanning applies the rules'
// scan-only masks.
func (sc *Scanner) matches(path, line string, scanning bool) []hit {
	return bothReadings(line, func(read string) []hit { return sc.matchesIn(path, read, scanning) })
}

// matchesIn are the matches in one reading of a line.
func (sc *Scanner) matchesIn(path, line string, scanning bool) []hit {
	var hs []hit
	for _, r := range sc.candidates(line) {
		if r.files == nil || path != "" && r.files(path) {
			hs = append(hs, r.hits(line, scanning)...)
		}
	}
	for _, m := range sc.gl.Blocking(path, line) {
		hs = append(hs, hit{rule: RuleSecrets, kind: m.ID, secret: true, s: m.Start, e: m.End})
	}
	for _, o := range sc.own {
		for from := 0; ; {
			i := strings.Index(line[from:], o)
			if i < 0 {
				break
			}
			hs = append(hs, hit{rule: RuleSecrets, kind: ownKind, secret: true, own: true, s: from + i, e: from + i + len(o)})
			from += i + len(o)
		}
	}
	return hs
}

// hits are one rule's matches in line. Matches of two readings may overlap;
// mergeHits makes one of them.
func (r rule) hits(line string, scanning bool) []hit {
	if !r.may(line) {
		return nil
	}
	if r.read == nil {
		return r.hitsIn(line, line, scanning)
	}
	seen := r.read(line)
	if seen == line {
		return r.hitsIn(line, line, scanning)
	}
	return append(without(r.hitsIn(line, line, scanning), r.publishedIn(seen)),
		without(r.hitsIn(line, seen, scanning), r.publishedIn(line))...)
}

// publishedIn are the published values of the reading seen: where each ends,
// with where it starts.
func (r rule) publishedIn(seen string) map[int]int {
	out := map[int]int{}
	if r.published == nil {
		return out
	}
	for _, m := range r.submatches(seen, seen) {
		if s, e, ok := r.published(seen, m); ok {
			out[e] = s
		}
	}
	return out
}

// without drops the hits that are a published value of the other reading with
// more or less in front of it.
func without(hs []hit, published map[int]int) []hit {
	return slices.DeleteFunc(hs, func(h hit) bool {
		s, ok := published[h.e]
		return ok && s != h.s
	})
}

// hitsIn are the matches in seen, a reading of line.
func (r rule) hitsIn(line, seen string, scanning bool) []hit {
	text := seen
	if scanning && r.mask != nil {
		text = r.mask(seen)
	}
	var out []hit
	var excepted func(s, e int) bool
	for _, m := range r.submatches(text, seen) {
		s, e, ok := r.matched(seen, m)
		if ok && (r.keep == nil || r.keep(seen, s, e)) {
			if r.except != nil {
				if excepted == nil {
					excepted = r.except(line)
				}
				if excepted(s, e) {
					continue
				}
			}
			if r.wholeRuns {
				// A match inside the run just taken is in it already: the run
				// is not walked again for it.
				if n := len(out); n > 0 && out[n-1].s <= s && e <= out[n-1].e {
					continue
				}
				s, e = badRuns(seen, s, e)
			}
			out = append(out, hit{rule: r.rule, kind: r.kind, secret: r.secret, markable: r.markable, s: s, e: e})
		}
	}
	return out
}

// submatches are the matches of r.re in text, a masked or unchanged reading
// seen of a line.
func (r rule) submatches(text, seen string) [][]int {
	var retry func(s, e int) bool
	if r.retry != nil {
		retry = func(s, e int) bool { return r.retry(seen, s, e) }
	}
	return findall.Submatches(r.re, text, func(m []int) (int, int) {
		s, e, _ := r.matched(seen, m)
		return s, e
	}, retry)
}

// matched is the reported span of the submatch index m of r.re.
func (r rule) matched(line string, m []int) (int, int, bool) {
	switch {
	case r.span != nil:
		return r.span(line, m)
	case len(m) >= 4 && m[2] >= 0:
		return m[2], m[3], true
	}
	return m[0], m[1], true
}

// mergeHits sorts by start and merges overlapping matches: the earlier start
// names the result, except that a specific secret names it over the password
// rule.
func mergeHits(hs []hit) []hit {
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].s < hs[j].s })
	var out []hit
	for _, h := range hs {
		n := len(out)
		if n == 0 || h.s >= out[n-1].e {
			out = append(out, h)
			continue
		}
		last := &out[n-1]
		last.e = max(last.e, h.e)
		last.secret = last.secret || h.secret
		last.own = last.own || h.own
		// The owner's own word says more than the number's shape.
		if last.kind == "phone" && h.kind == "owner-literal" ||
			last.kind == passwordKind && h.secret && h.kind != passwordKind {
			last.rule, last.kind = h.rule, h.kind
		}
	}
	return out
}

// Fingerprint is the value to put in Config.Fingerprints after "<kind>:".
func Fingerprint(match string) string {
	sum := sha256.Sum256([]byte(match))
	return hex.EncodeToString(sum[:])
}

// Advise returns the advisory findings of text: a random-looking value after
// key/secret/token/password context (the gitleaks generic rule). They never
// block, are not masked and never carry the value; the caller records them.
// Lines that already hold a blocking hit are not repeated here.
// name is the path of the file text is from.
func (sc *Scanner) Advise(name, text string) []Finding {
	if !sc.gl.MayBeGeneric(text) {
		return nil
	}
	var out []Finding
	onCurl := false
	for i, line := range strings.Split(text, "\n") {
		on := onCurl
		onCurl = gitleaks.GoesOnCurl(line, on)
		if !strings.Contains(line, gitleaksAllow) && sc.gl.Generic(line) && len(sc.within(on).find(name, line, true)) == 0 {
			out = append(out, Finding{Rule: RuleSecrets, Kind: genericKind, File: name, Line: i + 1})
		}
	}
	return out
}
