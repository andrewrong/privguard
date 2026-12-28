package main

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// destination is what a push address leads to.
type destination int

const (
	elsewhere    destination = iota // another host, or a directory
	onGitHub                        // a repository on github.com
	unrecognised                    // it may be on github.com
)

var (
	// helperAddress is one git gives to a remote helper.
	helperAddress = regexp.MustCompile(`^[A-Za-z0-9+.-]+::`)
	githubPath    = regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9._-]+$`)
)

// readAddress says where a push address leads and, on github.com, the
// "owner/repo" it names. Nothing else of the address is returned, since it may
// hold a credential.
func readAddress(address string) (string, destination) {
	switch {
	case helperAddress.MatchString(address):
		return "", unrecognised
	case strings.Contains(address, "://"):
		return readURL(address)
	}
	// As git does: host:path, unless a slash comes before the colon.
	host, path, ok := strings.Cut(address, ":")
	if !ok || host == "" || strings.Contains(host, "/") {
		return "", elsewhere
	}
	return readPath(host[strings.LastIndex(host, "@")+1:], path, true)
}

func readURL(address string) (string, destination) {
	u, err := url.Parse(address)
	if err != nil {
		return "", unrecognised
	}
	switch u.Scheme {
	case "file":
		return "", elsewhere
	case "https", "http", "git":
		return readPath(u.Hostname(), u.Path, false)
	case "ssh", "git+ssh", "ssh+git":
		return readPath(u.Hostname(), u.Path, true)
	}
	return "", unrecognised
}

// readPath reads the path on host. With ssh, a host may be an alias that only
// the ssh configuration resolves: one without a dot, or named after GitHub.
func readPath(host, path string, ssh bool) (string, destination) {
	switch host = strings.ToLower(host); host {
	case "github.com", "www.github.com", "ssh.github.com":
	default:
		if ssh && (!strings.Contains(host, ".") || strings.Contains(host, "github")) {
			return "", unrecognised
		}
		return "", elsewhere
	}
	name := strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if _, repo, _ := strings.Cut(name, "/"); !githubPath.MatchString(name) || repo == "." || repo == ".." {
		return "", unrecognised
	}
	return name, onGitHub
}

// pushed is what the push addresses of a repository name.
type pushed struct {
	names []string // the repositories on github.com, each of them once
	// untold says why there may be others; empty when there are none.
	untold string
}

// pushedTo reads every push address of the remotes of p, as git rewrites them
// for this user.
func (e examination) pushedTo(ctx context.Context, p place) pushed {
	const unreadable = "the push addresses cannot be read"
	var out pushed
	remotes, err := p.git(ctx, e.userGitEnv(), "remote")
	if err != nil {
		return pushed{untold: unreadable}
	}
	for _, remote := range strings.Fields(remotes) {
		addresses, err := p.git(ctx, e.userGitEnv(), "remote", "get-url", "--push", "--all", "--", remote)
		if err != nil {
			out.untold = unreadable
			continue
		}
		for _, address := range strings.Split(addresses, "\n") {
			switch name, to := readAddress(address); {
			case to == unrecognised:
				out.untold = "a push address is not recognised (an ssh alias, for example)"
			case to == onGitHub && !slices.ContainsFunc(out.names, func(n string) bool { return key(n) == key(name) }):
				out.names = append(out.names, name)
			}
		}
	}
	return out
}
