package privguard

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/andrewrong/privguard/internal/reserved"
)

// Values and files that cannot identify anyone or leak anything. The same rules
// serve every check (push gate, first-publication scan, tree baseline): they all
// go through Scanner and checkFileKnown.

// docPrefixes are the RFC 5737 (IPv4) and RFC 3849 (IPv6) documentation
// ranges. The private (RFC 1918) and shared (RFC 6598) ranges are deliberately
// absent: addresses there name real machines on real networks.
func docPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
}

// reservedHost reports whether host (no port) names nothing real: loopback,
// the unspecified address, the documentation ranges, localhost and
// *.localhost, host.docker.internal, and the names RFC 2606 and RFC 6761
// reserve (example.com/net/org and their subdomains, *.example, *.test,
// *.invalid).
func reservedHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.IsLoopback() || addr.IsUnspecified() {
			return true
		}
		for _, p := range docPrefixes() {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	labels := strings.Split(h, ".")
	if slices.Contains(reserved.Hosts(), h) || slices.Contains(reserved.Suffixes(), labels[len(labels)-1]) {
		return true
	}
	for _, d := range reserved.Domains() {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// notReservedHostPort is the host-port filter: "name:port" is dropped when the
// name is reserved.
func notReservedHostPort(line string, s, e int) bool {
	host, _, _ := strings.Cut(line[s:e], ":")
	return !reservedHost(host)
}

// keepURLCredentials judges a url-credentials candidate; [s,e) is the password
// and the host follows the "@". A reserved host or a single-label name (a
// compose service, a bare "db") is a fixture, not a credential for a real
// host. A password made of variables only is no credential, and a host that
// starts in the next string literal is read from there.
func keepURLCredentials(line string, s, e int) bool {
	keep, _ := judgeURLCredentials(line, s, e)
	return keep
}

// judgeURLCredentials is keepURLCredentials; read is how many bytes behind the
// password it read to find the host.
func judgeURLCredentials(line string, s, e int) (keep bool, read int) {
	if onlyVariables(line[s:e]) {
		return false, 0
	}
	// With no user name, a placeholder or a reference is a template.
	if strings.HasSuffix(line[:s], "://:") && (placeholder(line[s:e]) || reference(line[s:e])) {
		return false, 0
	}
	rest := strings.TrimPrefix(line[e:], "@")
	joined := seam(rest) > 0
	var host, after string
	front := rest
	if joined {
		front = pastSeams(rest)
	}
	if strings.HasPrefix(front, "[") {
		// A "/" is in no such host, so one that never closes is kept without
		// reading past the next URL.
		var closed bool
		host, after, closed = readHost(rest, "]/", joined)
		read = len(rest) - len(after)
		if !closed || after[0] != ']' {
			return true, read
		}
		host += "]"
	} else {
		host, after, _ = readHost(rest, hostEnd, joined)
		read = len(rest) - len(after)
		if joined && concatenates(after) {
			return true, read // the host goes on in a variable
		}
	}
	if host == "" {
		return true, read
	}
	if reservedHost(host) {
		return false, read
	}
	return strings.Contains(host, ".") || strings.Contains(host, ":"), read
}

// hostEnd are the bytes that end the host of a URL.
const hostEnd = ":/?#\"'`<>)] \t"

// minKeyBody is the shortest base64 body that counts as key material; real
// private keys are hundreds of characters long.
const minKeyBody = 40

// keepPrivateKey judges a key header match [s,e). When the same line also
// closes the block, the text between must be key material: a word or a
// placeholder ("secret") is a test fixture. A header with nothing closing it on
// the line opens a real multi-line block and always hits.
func keepPrivateKey(line string, s, e int) bool {
	rest := line[e:]
	end := strings.Index(rest, "-----END")
	if strings.HasPrefix(line[s:], "---- ") {
		end = strings.Index(rest, "---- END")
	}
	if end < 0 {
		return true
	}
	return keyBody(rest[:end])
}

// gitleaksAllow is the inline marker gitleaks itself honours; a line that
// carries it has no P1 hit. It exempts what overlapping matches merge into,
// when a secret is among them, the identity matches in it too: but never a
// local path, and never a value the caller supplied as its own secret.
const gitleaksAllow = "gitleaks:allow"

// envTemplate reports whether base is a committed environment template
// (.env.example, .env.sample, .env.template, also with a prefix): the file is
// allowed, its content is scanned like any other.
func envTemplate(base string) bool {
	b := strings.ToLower(base)
	for _, s := range []string{".env.example", ".env.sample", ".env.template"} {
		if strings.HasSuffix(b, s) {
			return true
		}
	}
	return false
}

// envFile reports whether base names a file of environment variables, which is
// never committed: .env, one of its variants, *.env or .envrc. A template is
// none.
func envFile(base string) bool {
	b := strings.ToLower(base)
	return !envTemplate(b) && (b == ".envrc" || strings.HasPrefix(b, ".env.") || strings.HasSuffix(b, ".env"))
}

// assetCaps are the small assets P3 lets through, with their size caps:
// images up to MaxImageBytes, audio and fonts up to MaxMediaBytes.
func assetCaps() map[string]int {
	m := map[string]int{}
	for _, e := range imageExts() {
		m[e] = MaxImageBytes
	}
	for _, e := range []string{".mp3", ".wav", ".ogg", ".m4a", ".flac", ".woff", ".woff2", ".ttf", ".otf"} {
		m[e] = MaxMediaBytes
	}
	return m
}

// screenshotName reports whether the path names a screenshot, which is never
// an asset (it shows a screen: the owner's).
func screenshotName(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{"screenshot", "screen-shot", "截图"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// binaryAsset reports whether name is an asset type that is binary by nature
// (every asset type but svg, which is markup).
func binaryAsset(ext string) bool {
	_, ok := assetCaps()[ext]
	return ok && ext != ".svg"
}

// skipsText reports whether the content of name is not read line by line: a
// file refused as binary or too large, and a binary asset.
func skipsText(ext string, content []byte, fs []Finding) bool {
	for _, f := range fs {
		if f.Kind == "binary" || f.Kind == "too-large" {
			return true
		}
	}
	return binaryAsset(ext) && isBinary(content)
}
