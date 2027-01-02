package privguard

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/internal/escape"
	"github.com/andrewrong/privguard/internal/lookalike"
)

// The patterns below describe forbidden shapes. They are assembled from
// pieces so that this file does not itself contain what it looks for.

func join(parts ...string) string { return strings.Join(parts, "") }

func builtinRules() []rule {
	pathPrefixes := join(`/Us`, `ers/|/ho`, `me/|/Vol`, `umes/|/priv`, `ate/tmp`)
	winPath := join(`[A-Za-z]:\\Us`, `ers\\`)
	// A prefix only counts at the start of a token, so URLs like
	// https://host/x/home/y are not paths.
	pathRe := `(?:^|[^\w.~-])((?:` + pathPrefixes + `|` + winPath + `)[^\s"'` + "`" + `<>)\]]*)`
	prefixRe := regexp.MustCompile(`^(?:` + pathPrefixes + `|` + winPath + `)`)
	ipv4 := `(?:\d{1,3}\.){3}\d{1,3}`
	// The first line of a PEM or PGP private key, and of one in the SSH2 form.
	keyBegin := join(`-----BEG`, `IN [A-Z ]*PRIV`, `ATE KEY(?: BLOCK)?-----|---- BEG`, `IN SSH2 [A-Z ]*PRIV`, `ATE KEY ----`)

	return slices.Concat([]rule{
		// P1: known credential formats are the gitleaks rules; here only the shapes they do not cover on one line.
		// Where markers count, gitleaks:allow exempts all three; a registered
		// "privguard:allow" reason exempts the password literal only.
		{rule: RuleSecrets, kind: keyKind, secret: true, re: regexp.MustCompile(keyBegin),
			pre: containsAny(`-----BEG`, `---- BEG`), keep: keepPrivateKey},
		{rule: RuleSecrets, kind: "url-credentials", secret: true, re: regexp.MustCompile(
			`://[^/\s:@]*:([^/\s@]+)@`), pre: contains(`://`), keep: keepURLCredentials},
		passwordRule(),

		// P2: local identity.
		{rule: RuleIdentity, kind: pathKind, re: regexp.MustCompile(pathRe), keep: namedPath(prefixRe),
			pre: containsAny(join(`/Us`, `ers/`), join(`/ho`, `me/`), join(`/Vol`, `umes/`), join(`/priv`, `ate/tmp`), join(`:\Us`, `ers\`))},
		{rule: RuleIdentity, kind: "email", re: regexp.MustCompile(
			`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`), pre: contains(`@`),
			keep: func(l string, s, e int) bool { return notPlaceholderEmail(l, s, e) && !forgeSSH(l, s, e) }},
		{rule: RuleIdentity, kind: "ipv4", re: regexp.MustCompile(
			`(?:^|[^\w.])(` + ipv4 + `(?::\d{1,5})?)(?:$|[^\w])`), pre: hasDigitDotDigit, keep: validIPv4, mask: lookalike.MaskBrowserVersions, span: ipv4Span},
		ipv6Rule(),
		{rule: RuleIdentity, kind: "host-port", re: regexp.MustCompile(
			`(?:^|[^\w.-])((?:localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}):\d{2,5})\b`),
			pre: hasColonDigits, keep: func(l string, s, e int) bool {
				return notFileLine(l, s, e) && notReservedHostPort(l, s, e) && !forgeSSHPath(l, s, e)
			}},
		{rule: RuleIdentity, kind: "chat-id", re: regexp.MustCompile(`(?:^|[^\w])(-100\d{9,})\b`), pre: contains(`-100`), keep: notZeroChatID},
		cardRule(),
	}, unquotedRules(), phoneRules())
}

// The prefilters are cheap necessary conditions for a rule's regexp: when one
// rejects a text, the regexp cannot match it. Go's regexp has no literal-prefix
// shortcut for these patterns, so skipping the NFA on texts and lines that lack
// the shape is most of the scan time.
func contains(lit string) func(string) bool {
	return func(s string) bool { return strings.Contains(s, lit) }
}

func containsAny(lits ...string) func(string) bool {
	return func(s string) bool {
		for _, l := range lits {
			if strings.Contains(s, l) {
				return true
			}
		}
		return false
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// hasDigitDotDigit: an IPv4 address holds a digit, a dot and a digit.
func hasDigitDotDigit(s string) bool {
	for i := 1; i+1 < len(s); i++ {
		if s[i] == '.' && isDigit(s[i-1]) && isDigit(s[i+1]) {
			return true
		}
	}
	return false
}

// hasColonDigits: host:port needs a colon and at least two port digits.
func hasColonDigits(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == ':' && isDigit(s[i+1]) && isDigit(s[i+2]) {
			return true
		}
	}
	return false
}

// notNoreply keeps an email match that is not a noreply address: a noreply
// local part, or a domain with a "noreply" label (users.noreply.github.com).
func notNoreply(line string, s, e int) bool {
	addr := strings.ToLower(line[s:e])
	at := strings.LastIndexByte(addr, '@')
	local, domain := addr[:at], addr[at+1:]
	if local == "noreply" || local == "no-reply" || local == "donotreply" {
		return false
	}
	return !slices.Contains(strings.Split(domain, "."), "noreply")
}

// notPlaceholderEmail is the P2 email filter: noreply addresses and addresses
// in the domains RFC 2606 reserves for examples cannot identify anyone.
func notPlaceholderEmail(line string, s, e int) bool {
	if !notNoreply(line, s, e) {
		return false
	}
	domain := strings.ToLower(line[s:e])
	host := domain[strings.LastIndexByte(domain, '@')+1:]
	return !reservedHost(host) && !lookalike.ScaledAsset(host)
}

// forgeHosts are the public code hosting sites whose SSH user is "git".
var forgeHosts = []string{"github.com", "gitlab.com", "bitbucket.org", "gitee.com", "codeberg.org"}

// forgeSSH reports that the email match [s,e) is the SSH login of a public
// forge, "git@host": the same for everyone, so it names nobody. An escape in
// front of it ("\n", "%20") is no part of the user.
func forgeSSH(line string, s, e int) bool {
	at := s + strings.LastIndexByte(line[s:e], '@')
	if !slices.Contains(forgeHosts, strings.ToLower(line[at+1:e])) {
		return false
	}
	if strings.EqualFold(line[s:at], "git") {
		return true
	}
	read := escape.BeforeNumber(line[max(0, s-1):at])
	end := strings.LastIndexByte(read, escape.Blank(" ")[0])
	return end >= 0 && strings.EqualFold(read[end+1:], "git")
}

// forgeSSHPath reports that the host-port match [s,e) is a forge's SSH login
// followed by a port or a numbered account and then a path.
func forgeSSHPath(line string, s, e int) bool {
	host, _, _ := strings.Cut(line[s:e], ":")
	return strings.HasSuffix(line[:s], "git@") && slices.Contains(forgeHosts, strings.ToLower(host)) &&
		strings.HasPrefix(line[e:], "/")
}

// dottedOn reports that a dot and a digit follow at e.
func dottedOn(line string, e int) bool {
	return e+1 < len(line) && line[e] == '.' && isDigit(line[e+1])
}

// ipv4Span is the address of an ipv4 match and its port. Digits after the
// colon that go on with a dot are no port: they start what follows, which is
// then judged by itself.
func ipv4Span(line string, m []int) (int, int, bool) {
	s, e := m[2], m[3]
	if colon := strings.LastIndexByte(line[s:e], ':'); colon >= 0 && dottedOn(line, e) {
		e = s + colon
	}
	return s, e, true
}

// validIPv4 keeps well-formed addresses except the reserved ones (reservedHost:
// loopback, 0.0.0.0, RFC 5737) and network ranges. RFC 1918 and CGNAT
// host addresses stay hits.
func validIPv4(line string, s, e int) bool {
	if dottedOn(line, e) {
		return false // part of a longer dotted number, e.g. a version
	}
	host, _, hasPort := strings.Cut(line[s:e], ":")
	if !hasPort && networkRange(host, line[e:]) {
		return false
	}
	octets := strings.Split(host, ".")
	for _, o := range octets {
		n, err := strconv.Atoi(o)
		if err != nil || n > 255 || (len(o) > 1 && o[0] == '0') {
			return false
		}
	}
	return !reservedHost(host)
}

// notFileLine rejects "name.go:12" style file:line references.
func notFileLine(line string, s, e int) bool {
	host, _, _ := strings.Cut(line[s:e], ":")
	return !lookalike.FileLine(host)
}
