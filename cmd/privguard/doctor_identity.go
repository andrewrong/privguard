package main

import (
	"context"
	"errors"

	"github.com/andrewrong/privguard"
)

// identity says when git would give a new commit an address that check-push
// refuses. It never tells the address.
func (e examination) identity(ctx context.Context, places []place, registered bool) []remark {
	refused := hint // nobody may ever push a clone that is not registered
	if registered {
		refused = problem
	}
	var out []remark
	switch email, err := places[0].git(ctx, e.userGitEnv(), "config", "--get", "user.email"); {
	case errors.Is(err, errNothing):
		out = append(out, remark{level: hint, text: "user.email is not set: git refuses to commit, or makes up an address that a push is refused for"})
	case err != nil:
		out = append(out, remark{level: unknown, text: "user.email cannot be read: " + err.Error()})
	case refusedAddress(email, email):
		out = append(out, remark{level: refused, text: "user.email is not a noreply address: a push of new commits is refused"})
	}
	return out
}

// refusedAddress asks the rule of check-push about a commit with these
// addresses.
func refusedAddress(author, committer string) bool {
	return len(privguard.CheckCommit(privguard.Commit{AuthorEmail: author, CommitterEmail: committer})) > 0
}
