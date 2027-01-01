package privguard

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The unquoted form of the password rule: in a configuration file a value
// needs no quotes, so the name of the key and of the file are what tell.

// configFile reports whether the file at name is a configuration file.
func configFile(name string) bool {
	base := strings.ToLower(path.Base(name))
	switch path.Ext(base) {
	case ".yaml", ".yml", ".ini", ".conf", ".cfg", ".toml", ".properties":
		return true
	}
	return envFile(base) || envTemplate(base)
}

// A key at the start of a line or of an entry of a flow mapping, its
// separator, and the value up to the next white space (in a flow mapping up to
// the end of the entry). Nothing behind the value is consumed.
const (
	configKey = `["']?([A-Za-z0-9_.-]+)["']?[ \t]*[:=][ \t]*`
	lineStart = `^[ \t]*(?:-[ \t]+|[#;]+[ \t]*|export[ \t]+)*`
	flowValue = `((?:\$\{[^{}\r\n]*\}|\{\{[^{}\r\n]*\}\}|\$__file\{[^{}\r\n]*\}|` +
		`ENC\[[^\[\] \t\r\n{}]*\]|ENC\([^() \t\r\n{}]*\)|\[\[\w+\]\]|ENV\[\w+\]|[^ \t\r\n,{}\]])+)`
)

// The two places of a key are matched apart: what one match takes, such as
// the "{" that opens a mapping behind a key, is still there for the other.
var (
	unquotedLineRE = regexp.MustCompile(`(?m)` + lineStart + configKey + `([^ \t\r\n]+)`)
	unquotedFlowRE = regexp.MustCompile(`[{,][ \t]*` + configKey + flowValue)
)

// fileKind is what the name of a configuration file says about its values.
type fileKind struct {
	yaml    bool // "!" and "*" start a tag and an alias
	catalog bool // it lies among translations (see inCatalog)
}

func kindOfFile(name string) fileKind {
	return fileKind{yaml: yamlFile(name), catalog: inCatalog(name)}
}

// unquotedRules are the password rule for the files of configFile, one pair
// for each fileKind.
func unquotedRules() []rule {
	of := func(kind fileKind, re *regexp.Regexp, span func(string, []int) (int, int, bool)) rule {
		return rule{rule: RuleSecrets, kind: passwordKind, secret: true, markable: true, re: re,
			files: func(name string) bool { return configFile(name) && kindOfFile(name) == kind },
			span:  span, pre: mayNameSecret}
	}
	var out []rule
	for _, kind := range []fileKind{{}, {yaml: true}, {catalog: true}, {yaml: true, catalog: true}} {
		out = append(out, of(kind, unquotedLineRE, lineSpan(kind)), of(kind, unquotedFlowRE, flowSpan(kind)))
	}
	return out
}

func yamlFile(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

func mayNameSecret(s string) bool {
	s = strings.ToLower(s)
	return slices.ContainsFunc([]string{"pass", "pwd", "secret", "token", "api"},
		func(w string) bool { return strings.Contains(s, w) })
}

// lineSpan reads the value of a match of unquotedLineRE, and says whether it
// is a password written out.
func lineSpan(kind fileKind) func(line string, m []int) (int, int, bool) {
	return func(line string, m []int) (int, int, bool) {
		s, e := m[4], m[5]
		return s, e, commentOnly(line[e:]) && !quoted(line[s:]) && unquotedPassword(line[m[2]:m[3]], line[s:e], kind)
	}
}

// flowSpan is lineSpan for unquotedFlowRE: the value of an entry of a flow
// mapping may also be followed by what ends the entry. The "{" of
// "${name:-word}" opens no mapping.
func flowSpan(kind fileKind) func(line string, m []int) (int, int, bool) {
	return func(line string, m []int) (int, int, bool) {
		s, e := m[4], m[5]
		return s, e, entryEnds(line[e:]) && !strings.HasSuffix(line[:m[0]], "$") && unquotedPassword(line[m[2]:m[3]], line[s:e], kind)
	}
}

// commentOnly reports that rest, what follows a value, is no more of it: the
// value is not text with spaces.
func commentOnly(rest string) bool {
	after := strings.TrimLeft(rest, " \t\r")
	return after == "" || len(after) < len(rest) && (after[0] == '#' || after[0] == ';')
}

// entryEnds is commentOnly for the value of an entry of a flow mapping.
func entryEnds(rest string) bool {
	after := strings.TrimLeft(rest, " \t\r")
	return after != "" && strings.IndexByte(",}]", after[0]) >= 0 || commentOnly(rest)
}

// quoted reports that s starts with a literal in quotes.
func quoted(s string) bool {
	return strings.IndexByte("\"'`", s[0]) >= 0 && strings.IndexByte(s[1:], s[0]) >= 0
}

// unquotedIn reports an unquoted password in line, a line of the file at name.
func unquotedIn(name, line string) bool {
	return slices.ContainsFunc(unquotedRules(), func(r rule) bool { return r.files(name) && len(r.hits(line, false)) > 0 })
}

// The sorts of key that hold a secret value.
const (
	noSecret = iota
	passwordKey
	tokenKey
)

// keyClass reads what the last part of a key name says about its value.
func keyClass(key string) int {
	parts := words(key[strings.LastIndexByte(key, '.')+1:])
	if len(parts) == 0 {
		return noSecret
	}
	last := strings.ToLower(parts[len(parts)-1])
	two := last
	if len(parts) > 1 {
		two = strings.ToLower(parts[len(parts)-2]) + last
	}
	switch {
	case last == "password" || last == "passwd" || last == "pwd" || last == "pass" || two == "password":
		return passwordKey
	case last == "secret" || last == "token" || last == "apikey" || two == "apikey":
		return tokenKey
	}
	return noSecret
}

func unquotedPassword(key, value string, kind fileKind) bool {
	class := keyClass(key)
	if class == noSecret || utf8.RuneCountInString(value) < minPassword {
		return false
	}
	if class == tokenKey && !(strings.ContainsFunc(value, unicode.IsLetter) && strings.ContainsFunc(value, unicode.IsDigit)) {
		return false
	}
	if kind.yaml && (value[0] == '!' || aliasRE.MatchString(value)) {
		return false
	}
	return !forPeople(value) && !reference(value) && !standsFor(value) &&
		!numberRE.MatchString(value) && !filePath(value) && !urlRE.MatchString(value) &&
		!wholeValueRE.MatchString(value) &&
		!(kind.catalog && onlyLetters(value)) && !interfaceName(value) &&
		!(class == tokenKey && resourceRE.MatchString(value))
}

var (
	aliasRE  = regexp.MustCompile(`^\*[\w.-]+$`)
	numberRE = regexp.MustCompile(`^[+-]?\d[\d_.]*$`)
	urlRE    = regexp.MustCompile(`^[A-Za-z][\w+.-]*://`)
	pathRE   = regexp.MustCompile(`^(?:\.{0,2}/|~/|\$\{?\w+\}?/|[A-Za-z]:\\)|/.*\.[A-Za-z]{1,5}$`)
	// A value made of these words only says what belongs in its place.
	dummyRE = regexp.MustCompile(`(?i)^(?:(?:change|me|testing|test|password|passwd|your|my|here|secret|token|apikey|api|key|sample|dummy|placeholder)[-_.]?)+$`)
)

func filePath(v string) bool { return pathRE.MatchString(v) }

// standsFor is placeholder for a value without quotes, which more often only
// says what belongs there.
func standsFor(v string) bool {
	low := strings.ToLower(v)
	return placeholder(v) || dummyRE.MatchString(v) ||
		strings.HasPrefix(low, "your-") || strings.HasPrefix(low, "your_") || strings.HasPrefix(low, "[redacted:") ||
		slices.ContainsFunc([]string{"changeme", "example", "xxxx"}, func(w string) bool { return strings.Contains(low, w) })
}
