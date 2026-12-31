package review

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andrewrong/privguard"
)

// ownerWord stands for the account in the repository's own address.
const ownerWord = "owner"

// address finds the own address of a repository, as host/account/name or
// host:account/name in any case; its group is the account. The zero value is no
// address.
type address struct{ re *regexp.Regexp }

// originAddress is the address the local git config of dir gives for origin, as
// it is written there. Nothing the repository holds is asked, so no content can
// name an address of its own.
func originAddress(ctx context.Context, dir string) (address, error) {
	cmd := exec.CommandContext(ctx, "git", "config", "--local", "--null", "--get-all", "remote.origin.url")
	cmd.Dir, cmd.Env = dir, privguard.ScrubbedGitEnv()
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return address{}, nil // there is no origin
	}
	if err != nil {
		return address{}, fmt.Errorf("review: read the address of origin: %w", err)
	}
	// The one git fetches from, with any line break it holds.
	first, _, _ := strings.Cut(string(out), "\x00")
	return parseAddress(first), nil
}

// parseAddress is the address raw names, or none. It knows https, ssh and
// "git@host:account/name", with a host and two parts of a path; a local path is
// none of them.
func parseAddress(raw string) address {
	host, path, ok := "", "", false
	if rest, scp := strings.CutPrefix(raw, "git@"); scp {
		host, path, ok = strings.Cut(rest, ":")
		ok = ok && !strings.Contains(host, "/")
	} else if u, err := url.Parse(raw); err == nil && (u.Scheme == "https" || u.Scheme == "ssh") {
		host, ok = u.Hostname(), true
		path = strings.TrimPrefix(u.Path, "/")
	}
	path = strings.TrimRight(strings.TrimSuffix(strings.TrimRight(path, "/"), ".git"), "/")
	parts := strings.Split(path, "/")
	if !ok || host == "" || len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return address{}
	}
	if !isText(host) || !isText(parts[0]) || !isText(parts[1]) {
		return address{}
	}
	re, err := regexp.Compile(`(?i)` + regexp.QuoteMeta(host) + `[/:](` +
		regexp.QuoteMeta(parts[0]) + `)/` + regexp.QuoteMeta(parts[1]))
	if err != nil { // too long for an expression; err would repeat the address
		return address{}
	}
	return address{re}
}

// isText reports whether s is UTF-8 without a control character.
func isText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// hide is text with ownerWord for the account wherever the address stands.
func (a address) hide(text string) string {
	if a.re == nil {
		return text
	}
	var out strings.Builder
	done := 0
	for _, m := range a.re.FindAllStringSubmatchIndex(text, -1) {
		if m[0] > 0 && (inName(text[m[0]-1]) || text[m[0]-1] == '.') || !nameEnds(text[m[1]:]) {
			continue // another host or repository
		}
		out.WriteString(text[done:m[2]])
		out.WriteString(ownerWord)
		done = m[3]
	}
	out.WriteString(text[done:])
	return out.String()
}

// nameEnds reports whether a repository name ends where rest begins. A ".git"
// or a full stop may follow it, but no more of a name after them.
func nameEnds(rest string) bool {
	if len(rest) >= 4 && strings.EqualFold(rest[:4], ".git") {
		rest = rest[4:]
	}
	rest = strings.TrimPrefix(rest, ".")
	return rest == "" || !inName(rest[0])
}

// inName reports whether c is a letter, digit, hyphen or underscore of ASCII,
// which names of hosts and repositories are made of.
func inName(c byte) bool {
	return c == '-' || c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}
