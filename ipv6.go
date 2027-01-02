package privguard

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// ipv6Rule finds IPv6 addresses. A candidate is a whole run of the bytes an
// address or a word is made of, so that nothing is cut out of a longer one;
// net/netip says whether it is an address.
func ipv6Rule() rule {
	return rule{rule: RuleIdentity, kind: "ipv6", re: regexp.MustCompile(`[\w.:]*:[\w.]*:[\w.:]*`),
		pre: func(s string) bool { return strings.Count(s, ":") >= 2 }, span: ipv6Span}
}

// ipv6Ranges are the addresses that name a machine or a network: global
// unicast, unique local and link-local.
func ipv6Ranges() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("2000::/3"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
}

// ipv6Documentation are the ranges of RFC 3849 and RFC 9637. The second one
// is for this rule only: it is not among docPrefixes, which judge the host of a
// URL with a password too.
func ipv6Documentation() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("3fff::/20"),
	}
}

// ipv6Passed are three single addresses that pass; their neighbours do not.
// fe80::1 is what the loopback interface of every macOS machine carries. The
// other two are values the tests of this repository made up and published in
// its history before this rule: CI scans the whole history, so they would
// refuse it for ever.
func ipv6Passed() []netip.Addr {
	return []netip.Addr{
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("fd00::5"),
		netip.MustParseAddr("2001:db9::1:1"),
	}
}

func within(addr netip.Addr, ranges []netip.Prefix) bool {
	return slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// maxIPv6 is the length of the longest address: eight groups of which the last
// two are written with dots (six times "ffff:" and fifteen bytes of IPv4).
const maxIPv6 = 45

// ipv6Span is the address in the run m, with its zone. A "label:" in front of
// the address is no part of it.
func ipv6Span(line string, m []int) (int, int, bool) {
	s, e := m[0], trimPunctuation(line, m[0], m[1])
	for ; s >= 0; s = afterLabel(line, m[0], s, e) {
		// Every label of a long run is a place to start from: what no address
		// can be is not read to its end each time.
		if e-s > maxIPv6 {
			continue
		}
		addr, err := netip.ParseAddr(line[s:e])
		if err != nil || !within(addr, ipv6Ranges()) {
			continue
		}
		if within(addr, ipv6Documentation()) || slices.Contains(ipv6Passed(), addr) || wideNetwork(line[s:e], line[e:], 32) || slice(line, s, e) {
			break
		}
		return s, zoneEnd(line, e), true
	}
	return 0, 0, false
}

// slice reports that line[s:e] is the start and step of a slice, "a[2000::3]":
// two decimal numbers alone in brackets that follow what can be indexed. A URL
// puts its brackets behind "//".
func slice(line string, s, e int) bool {
	return sliceRE.MatchString(line[s:e]) && indexRE.MatchString(line[max(0, s-2):s]) && strings.HasPrefix(line[e:], "]")
}

var (
	sliceRE = regexp.MustCompile(`^\d+::\d+$`)
	indexRE = regexp.MustCompile(`[\w)\]]\[$`)
)

// trimPunctuation is the end of line[s:e] without the full stops and the
// single colon of the sentence behind it; "::" belongs to an address.
func trimPunctuation(line string, s, e int) int {
	for e > s {
		run := line[s:e]
		last := run[len(run)-1]
		if last != '.' && (last != ':' || strings.HasSuffix(run, "::") && !strings.HasSuffix(run, ":::")) {
			break
		}
		e--
	}
	return e
}

// afterLabel is the next place from s on where an address may start in the run
// that begins at start: behind a single colon that ends the first word of the
// run, or a word that no address holds. -1: none.
func afterLabel(line string, start, s, e int) int {
	for i := s; i < e; i++ {
		if line[i] != ':' || i+1 >= e || line[i+1] == ':' || i > start && line[i-1] == ':' {
			continue
		}
		word := line[start:i]
		if j := strings.LastIndexByte(word, ':'); j >= 0 && strings.Trim(word[j+1:], "0123456789abcdefABCDEF.") == "" {
			continue
		}
		return i + 1
	}
	return -1
}

// zoneEnd is the end of the address that ends at e with its zone ("%en0").
func zoneEnd(line string, e int) int {
	m := zoneRE.FindString(line[e:])
	return e + len(m)
}

var zoneRE = regexp.MustCompile(`^%[\w.-]*\w`)
