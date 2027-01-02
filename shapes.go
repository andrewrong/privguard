package privguard

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

// The filters: shapes that only look like a private value. Each one is
// narrow, so that whatever could carry a real value stays a hit.

// notZeroChatID drops the numeric bound "-100" followed by zeros only, which
// no chat has as its id.
func notZeroChatID(line string, s, e int) bool {
	return strings.Trim(line[s+len("-100"):e], "0") != ""
}

func letterOrDigit(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// namedPath keeps an abs-path match that names something after its prefix: a
// bare or elided prefix ("...") identifies nobody. A name quoted after the
// prefix (nextNameRE) counts.
func namedPath(prefix *regexp.Regexp) func(string, int, int) bool {
	return func(line string, s, e int) bool {
		rest := prefix.ReplaceAllString(line[s:e], "")
		return strings.IndexFunc(rest, letterOrDigit) >= 0 || nextNameRE.MatchString(line[e:])
	}
}

// nextNameRE is a name just past a match that stopped at a quote: quoted as a
// shell writes it, or in the string literal concatenated next.
var nextNameRE = regexp.MustCompile(`^(?:["'\x60]\s*\+\s*["'\x60]|["'])[._-]*[\p{L}\p{N}]`)

// variableRE is a url password that is nothing but names concatenated between
// two string literals ("+pw+"): no literal is part of it.
var variableRE = regexp.MustCompile(`^["'\x60](?:\+[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)+\+["'\x60]$`)

func onlyVariables(pw string) bool {
	return variableRE.MatchString(pw) && pw[0] == pw[len(pw)-1]
}

// seamRE is the seam between two adjacent string literals, where a text starts.
var seamRE = regexp.MustCompile(`^(?:"\s*\+\s*"|'\s*\+\s*'|\x60\s*\+\s*\x60)`)

// quotes are the bytes a seam starts with.
const quotes = "\"'`"

// seam is the length of the seam s starts with, 0 for none.
func seam(s string) int {
	if s == "" || strings.IndexByte(quotes, s[0]) < 0 {
		return 0
	}
	return len(seamRE.FindString(s))
}

// pastSeams is s without the seams it starts with.
func pastSeams(s string) string {
	for n := seam(s); n > 0; n = seam(s) {
		s = s[n:]
	}
	return s
}

// readHost is the text of s up to the first byte of stop, and what follows from
// that byte on; found is false when there is none. joined: a host that starts
// in the literal after the "@" (`"@"+"host"`) is read with the seams between
// the literals taken out. Nothing past the byte it stops at is read.
func readHost(s, stop string, joined bool) (host, after string, found bool) {
	ends := stop
	if joined {
		ends += quotes
	}
	var b strings.Builder
	for {
		if joined {
			s = pastSeams(s)
		}
		i := strings.IndexAny(s, ends)
		if i < 0 {
			b.WriteString(s)
			return b.String(), "", false
		}
		b.WriteString(s[:i])
		s = s[i:]
		switch {
		case joined && seam(s) > 0:
		case strings.IndexByte(stop, s[0]) >= 0:
			return b.String(), s, true
		default: // a quote that ends nothing here
			b.WriteByte(s[0])
			s = s[1:]
		}
	}
}

// concatenates reports whether s, what follows a joined host, closes a literal
// that is added to something.
func concatenates(s string) bool {
	if s == "" || strings.IndexByte(quotes, s[0]) < 0 {
		return false
	}
	rest := strings.TrimLeft(s[1:], " \t")
	for seam(rest) > 0 {
		rest = strings.TrimLeft(rest[seam(rest):], " \t")
	}
	return strings.HasPrefix(rest, "+")
}

// networkRange reports whether after, the text following the address host,
// makes it a network in CIDR form: a prefix length of /24 or shorter with all
// host bits zero. A host address with a "/N" suffix is not one.
func networkRange(host, after string) bool { return wideNetwork(host, after, 24) }

// wideNetwork reports that after makes host a network of at most most bits,
// with no bit of a host set.
func wideNetwork(host, after string, most int) bool {
	m := prefixLenRE.FindStringSubmatch(after)
	if m == nil {
		return false
	}
	p, err := netip.ParsePrefix(host + "/" + m[1])
	return err == nil && p.Bits() <= most && p.Masked() == p
}

// prefixLenRE is "/N" with nothing that would make it part of a URL path.
var prefixLenRE = regexp.MustCompile(`^/(\d{1,2})(?:$|\.(?:$|\D)|[^\w./])`)
