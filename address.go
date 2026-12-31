package privguard

import (
	"regexp"
	"slices"
	"strings"
)

// addressRE is the authority of a URL that carries user information.
// Submatch 1 is the user information, submatch 2 the host with its port.
var addressRE = regexp.MustCompile(
	`://([^/\s@:?#"'\x60<>,;]*:[^/\s@"\x60<>]*|[^/\s@:?#"'\x60<>,;]*)@(` + authorityHost + `)`)

const authorityHost = `(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?`

// hostRE is the host, with its port, that follows the "@" of an address.
var hostRE = regexp.MustCompile(`^@` + authorityHost)

// urlAddress holds the offsets of "userinfo@host:port" in a line.
type urlAddress struct{ user, at, end int }

// secretAddresses are the addresses in line whose user information is made
// with one of the secrets of hs, an own secret excepted. A match of
// url-credentials says itself where its address is; another secret has to be a
// whole part, between the colons, of the user information: what only follows a
// URL without credentials is not its user.
func secretAddresses(line string, hs []hit) []urlAddress {
	var out []urlAddress
	for _, h := range hs {
		if h.kind != urlKind {
			continue
		}
		if host := hostRE.FindString(line[h.e:]); host != "" {
			out = append(out, urlAddress{user: strings.LastIndex(line[:h.s], "://") + 3, at: h.e, end: h.e + len(host)})
		}
	}
	for _, m := range addressRE.FindAllStringSubmatchIndex(line, -1) {
		a := urlAddress{user: m[2], at: m[3], end: m[5]}
		if slices.ContainsFunc(hs, func(h hit) bool { return h.secret && !h.own && a.holds(line, h) }) {
			out = append(out, a)
		}
	}
	return out
}

// holds reports whether h covers a whole part of the user information of a.
func (a urlAddress) holds(line string, h hit) bool {
	s := a.user
	for _, part := range strings.Split(line[a.user:a.at], ":") {
		if part != "" && h.s <= s && s+len(part) <= h.e {
			return true
		}
		s += len(part) + 1
	}
	return false
}

// reads reports whether h is only a way to read a: "credentials@host" as an
// email address, or its host and port.
func (a urlAddress) reads(h hit) bool {
	switch h.kind {
	case emailKind:
		return a.user <= h.s && h.s < a.at && a.at < h.e && h.e <= a.end
	case hostPortKind, ipv4Kind:
		return a.at < h.s && h.e <= a.end
	}
	return false
}
