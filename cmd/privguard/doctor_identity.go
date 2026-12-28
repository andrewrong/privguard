package main

import (
	"context"
	"errors"
	"strings"

	"github.com/andrewrong/privguard"
)

// identity forecasts what check-push refuses because of an address: in the
// commits a new one would get, and in those that no remote has yet. It never
// tells an address.
func (e examination) identity(ctx context.Context, places []place, registered bool) []remark {
	refused := hint // nobody may ever push a clone that is not registered
	if registered {
		refused = problem
	}
	var out []remark
	switch email, err := places[0].git(ctx, e.userGitEnv(), "config", "--get", "user.email"); {
	case errors.Is(err, errNothing):
		out = append(out, remark{hint, "user.email is not set: git refuses to commit, or makes up an address that a push is refused for"})
	case err != nil:
		out = append(out, remark{unknown, "user.email cannot be read: " + err.Error()})
	case refusedAddress(email, email):
		out = append(out, remark{refused, "user.email is not a noreply address: a push of new commits is refused"})
	}
	switch n, err := refusedCommits(ctx, places); {
	case err != nil:
		out = append(out, remark{unknown, "the commits that no remote has cannot be read: " + err.Error()})
	case n > 0:
		out = append(out, remark{refused, plural(n, "commit") + " that no remote has: refused for an author or committer address that is not a noreply address"})
	}
	return out
}

// refusedCommits counts the commits of the branches, the tags and the HEAD of
// each place that no remote-tracking ref has and check-push refuses for their
// addresses.
func refusedCommits(ctx context.Context, places []place) (int, error) {
	env := privguard.ScrubbedGitEnv() // as check-push reads them
	args := []string{"log", "--no-show-signature", "--format=%ae%x00%ce"}
	for _, p := range places {
		head, err := p.git(ctx, env, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
		switch {
		case errors.Is(err, errNothing): // no commit yet
		case err != nil:
			return 0, err
		default:
			args = append(args, head)
		}
	}
	out, err := places[0].git(ctx, env, append(args, "--branches", "--tags", "--not", "--remotes", "--")...)
	if err != nil || out == "" {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if author, committer, _ := strings.Cut(line, "\x00"); refusedAddress(author, committer) {
			n++
		}
	}
	return n, nil
}

// refusedAddress asks the rule of check-push about a commit with these
// addresses.
func refusedAddress(author, committer string) bool {
	return len(privguard.CheckCommit(privguard.Commit{AuthorEmail: author, CommitterEmail: committer})) > 0
}
