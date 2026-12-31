// Package gitleaks matches lines against the known-format secret rules of
// gitleaks v8 (MIT): its default rule set, vendored as gitleaks.toml and read
// with a light loader instead of importing the module, whose dependency tree is
// far larger than the part used here. Every rule except generic-api-key is a
// blocking one; that one is matched separately, to advise only.
package gitleaks

import (
	"crypto/sha256"
	_ "embed" // the vendored default rule set
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"

	"github.com/andrewrong/privguard/internal/findall"
)

//go:embed gitleaks.toml
var gitleaksTOML string

// genericID is the one rule that only advises.
const genericID = "generic-api-key"

// The vendored Azure AD client secret rule wants one of a few characters around
// its value, so a secret with a colon or a pipe behind it is not one. It is read
// with more of them here; the value and every other condition stay as vendored.
const (
	azureID    = "azure-ad-client-secret"
	azureRegex = `(?:^|[\\'"\x60\s>=:(,)<;/|])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),:;=/|(>])`
)

// curlUserID is the rule of a password given to curl. It takes everything up to
// the last -u of a line, so it is asked again for what is in front of each.
const curlUserID = "curl-auth-user"

// Match is the span [Start,End) of a secret in a line and the id of the rule
// that found it.
type Match struct {
	ID         string
	Start, End int
}

type tomlAllow struct {
	Paths       []string
	Regexes     []string
	Stopwords   []string
	RegexTarget string
	Condition   string
}

type tomlRule struct {
	ID          string
	Regex       string
	Path        string
	Keywords    []string
	Entropy     float64
	SecretGroup int
	Allowlists  []tomlAllow
}

type tomlFile struct {
	Allowlist tomlAllow
	Rules     []tomlRule
}

// allow is a compiled allowlist. Path allowlists are not applied: no
// file escapes the content rules, so a paths criterion is never met.
type allow struct {
	paths   bool // the allowlist has a paths criterion
	regexes []*regexp.Regexp
	stops   []string
	target  string // secret (default), match or line
	and     bool
}

func compileAllow(a tomlAllow) allow {
	out := allow{paths: len(a.Paths) > 0, stops: lowerAll(a.Stopwords), target: a.RegexTarget, and: strings.EqualFold(a.Condition, "AND")}
	for _, p := range a.Regexes {
		if re, err := regexp.Compile(p); err == nil {
			out.regexes = append(out.regexes, re)
		}
	}
	return out
}

func lowerAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// excuses reports whether the allowlist clears a finding whose secret is
// secret, whole match match, on line.
func (a allow) excuses(secret, match, line string) bool {
	var crit []bool
	if a.paths {
		crit = append(crit, false)
	}
	if len(a.regexes) > 0 {
		target := secret
		switch a.target {
		case "match":
			target = match
		case "line":
			target = line
		}
		crit = append(crit, anyMatch(a.regexes, target))
	}
	if len(a.stops) > 0 {
		low, hit := strings.ToLower(secret), false
		for _, w := range a.stops {
			if strings.Contains(low, w) {
				hit = true
				break
			}
		}
		crit = append(crit, hit)
	}
	if len(crit) == 0 {
		return false
	}
	for _, c := range crit {
		if c && !a.and {
			return true
		}
		if !c && a.and {
			return false
		}
	}
	return a.and
}

// glRule is one rule; its expressions compile on first use, so a text that
// holds none of a rule's keywords never pays for it.
type glRule struct {
	raw   tomlRule
	id    string
	low   []string
	once  sync.Once
	re    *regexp.Regexp
	path  *regexp.Regexp
	allow []allow
	err   error
}

func (r *glRule) compile() error {
	r.once.Do(func() {
		if r.re, r.err = regexp.Compile(r.raw.Regex); r.err != nil {
			r.err = fmt.Errorf("privguard: rule %s: %w", r.id, r.err)
			return
		}
		if r.raw.Path != "" {
			if r.path, r.err = regexp.Compile(r.raw.Path); r.err != nil {
				r.err = fmt.Errorf("privguard: rule %s path: %w", r.id, r.err)
				return
			}
		}
		for _, a := range r.raw.Allowlists {
			r.allow = append(r.allow, compileAllow(a))
		}
	})
	return r.err
}

// hasKeyword is gitleaks' cheap prefilter: low is the lower-cased text.
func (r *glRule) hasKeyword(low string) bool {
	if r.raw.Regex == "" {
		return false // path-only rule: an empty regexp never yields a hit
	}
	if len(r.low) == 0 {
		return true
	}
	for _, k := range r.low {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

// Set is the parsed rule set.
type Set struct {
	blocking []*glRule
	generic  *glRule
	global   allow
}

// Digest is the SHA-256 of the embedded rule file, in hexadecimal.
func Digest() string {
	sum := sha256.Sum256([]byte(gitleaksTOML))
	return hex.EncodeToString(sum[:])
}

// parsed parses the embedded rules on the first call; every call gives that
// answer, the error included. Nothing changes the set it returns.
var parsed = sync.OnceValues(parse)

// Load is the embedded rules, parsed once per process. The sets share their
// rules and are safe for concurrent use.
func Load() (*Set, error) {
	shared, err := parsed()
	if err != nil {
		return nil, err
	}
	// A copy: what a caller assigns to its set reaches no other one.
	set := *shared
	return &set, nil
}

func parse() (*Set, error) {
	var f tomlFile
	if _, err := toml.Decode(gitleaksTOML, &f); err != nil {
		return nil, fmt.Errorf("privguard: embedded rules: %w", err)
	}
	set := &Set{global: compileAllow(f.Allowlist)}
	for _, tr := range f.Rules {
		if tr.ID == azureID {
			tr.Regex = azureRegex
		}
		r := &glRule{raw: tr, id: tr.ID, low: lowerAll(tr.Keywords)}
		if tr.ID == genericID {
			set.generic = r
		} else {
			set.blocking = append(set.blocking, r)
		}
	}
	if set.generic == nil {
		return nil, fmt.Errorf("privguard: embedded rules have no %s", genericID)
	}
	return set, nil
}

// IDs are the ids of the blocking rules in the set.
func (g *Set) IDs() []string {
	out := make([]string, len(g.blocking))
	for i, r := range g.blocking {
		out[i] = r.id
	}
	return out
}

// AllIDs are the ids of every rule in the set, the advisory one included.
func (g *Set) AllIDs() []string { return append(g.IDs(), g.generic.id) }

// Empty reports that the set has no blocking rule.
func (g *Set) Empty() bool { return len(g.blocking) == 0 }

// WithKeywordsIn is the set restricted to the blocking rules that can match
// somewhere in text.
func (g *Set) WithKeywordsIn(text string) *Set {
	low := strings.ToLower(text)
	cp := &Set{global: g.global, generic: g.generic}
	for _, r := range g.blocking {
		if r.hasKeyword(low) {
			cp.blocking = append(cp.blocking, r)
		}
	}
	return cp
}

// GenericOnly is the set without its blocking rules.
func (g *Set) GenericOnly() *Set { return &Set{generic: g.generic} }

// scan applies one rule to line of the file at path. A rule with a path
// condition applies to matching files only; path may be empty (PR text, Redact
// and the line redactors have none), and then every rule applies.
func (g *Set) scan(r *glRule, path, line string) []Match {
	if r.compile() != nil || (r.path != nil && path != "" && !r.path.MatchString(path)) {
		return nil
	}
	var out []Match
	for _, m := range r.submatches(line) {
		s, e := r.secretSpan(m)
		if s < 0 || e <= s {
			continue
		}
		secret, match := line[s:e], line[m[0]:m[1]]
		if r.raw.Entropy != 0 && shannon(secret) <= r.raw.Entropy {
			continue
		}
		if g.global.excuses(secret, match, line) || r.excused(secret, match, line) {
			continue
		}
		out = append(out, Match{ID: r.id, Start: s, End: e})
	}
	return out
}

// submatches are the matches of the rule in line.
func (r *glRule) submatches(line string) [][]int {
	if r.id != curlUserID {
		return findall.Submatches(r.re, line, r.secretSpan, nil)
	}
	var out [][]int
	for end := len(line); ; {
		m := r.re.FindStringSubmatchIndex(line[:end])
		if m == nil {
			return out
		}
		out = append(out, m)
		end, _ = r.secretSpan(m)
	}
}

// secretSpan is the span of the secret in one match: the rule's secret group,
// else the first non-empty capture group, else the whole match.
func (r *glRule) secretSpan(m []int) (int, int) {
	if r.raw.SecretGroup > 0 && 2*r.raw.SecretGroup+1 < len(m) {
		return m[2*r.raw.SecretGroup], m[2*r.raw.SecretGroup+1]
	}
	for i := 2; i+1 < len(m); i += 2 {
		if m[i] >= 0 && m[i+1] > m[i] {
			return m[i], m[i+1]
		}
	}
	return m[0], m[1]
}

// excused reports whether one of the rule's own allowlists clears the hit.
func (r *glRule) excused(secret, match, line string) bool {
	for _, a := range r.allow {
		if a.excuses(secret, match, line) {
			return true
		}
	}
	return false
}

// Blocking are the hits of the blocking rules in line, a line of the file at
// path.
func (g *Set) Blocking(path, line string) []Match {
	low := strings.ToLower(line)
	var out []Match
	for _, r := range g.blocking {
		if r.hasKeyword(low) {
			out = append(out, g.scan(r, path, line)...)
		}
	}
	return out
}

// MayBeGeneric reports whether some line of text could match the advisory rule.
func (g *Set) MayBeGeneric(text string) bool {
	return g.generic.hasKeyword(strings.ToLower(text))
}

// Generic reports whether the advisory rule matches line.
func (g *Set) Generic(line string) bool { return len(g.scan(g.generic, "", line)) > 0 }

// shannon is the Shannon entropy of s over its bytes, in bits per byte.
func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]float64
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n, h := float64(len(s)), 0.0
	for _, f := range freq {
		if f > 0 {
			p := f / n
			h -= p * math.Log2(p)
		}
	}
	return h
}
