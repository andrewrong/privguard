package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard"
)

// forecastLimit is how long the trial of one repository may take.
const forecastLimit = time.Minute

// forecast tries check-push on the repository of p, as if every local branch
// were pushed now, and says how many findings of each kind it would report. A
// repository without a commit that no remote-tracking ref has is not tried. It
// fetches nothing and tells no value, file or line.
func (e examination) forecast(ctx context.Context, p place, registered bool) []remark {
	refs, err := unpushedBranches(ctx, p)
	switch {
	case err != nil:
		return []remark{{level: unknown, text: "the unpushed commits cannot be read: " + err.Error()}}
	case len(refs) == 0:
		return nil
	}
	refused := hint // nobody may ever push a clone that is not registered
	if registered {
		refused = problem
	}
	ctx, cancel := e.withTimeout(ctx, forecastLimit)
	defer cancel()
	out, err := e.tryPush(ctx, p, refs, refused)
	switch {
	case ctx.Err() != nil: // whatever was found by then is not all of it
		return []remark{{level: unknown, text: fmt.Sprintf("the unpushed commits were not judged: the trial of check-push did not finish within %v", forecastLimit)}}
	case err != nil:
		return []remark{{level: unknown, text: "the unpushed commits cannot be judged: " + err.Error()}}
	}
	return out
}

// tryPush is check-push of refs; refused is the level of a refusal.
func (e examination) tryPush(ctx context.Context, p place, refs []privguard.PushRef, refused level) ([]remark, error) {
	quiet := e.app
	quiet.stderr = io.Discard // what it warns of is said once, not per repository
	check, err := quiet.pushCheck(ctx, e.home, location{dir: p.dir, gitDir: p.gitDir})
	if err != nil {
		return []remark{{level: refused, text: "a push of the unpushed commits is refused, since check-push cannot judge it: " + err.Error()}}, nil
	}
	var reminders []remark
	check.Warn, check.NoLazyFetch = nil, true
	check.Reminded = func(kind string, places int) {
		reminders = append(reminders, remark{level: hint, text: fmt.Sprintf("a push of the unpushed commits is not refused, only reminded: %s of %s, %s",
			plural(places, "place"), kind, reminderHint(kind))})
	}
	err = check.Check(ctx, p.dir, refs)
	var refusal *privguard.Refusal
	switch {
	case errors.As(err, &refusal):
		return append(refusedRemarks(refused, refusal.Findings), reminders...), nil
	case err != nil:
		return nil, err
	}
	return reminders, nil
}

// refusedRemarks is one remark for each kind of findings, counted as the lines
// check-push prints.
func refusedRemarks(l level, findings []privguard.Finding) []remark {
	lines := map[string]string{} // the kind of each distinct line
	for _, f := range findings {
		lines[f.String()] = f.Kind
	}
	counts := map[string]int{}
	for _, kind := range lines {
		counts[kind]++
	}
	var out []remark
	for _, kind := range slices.Sorted(maps.Keys(counts)) {
		out = append(out, remark{level: l, text: fmt.Sprintf("a push of the unpushed commits is refused: %s of %s; %s",
			plural(counts[kind], "finding"), kind, fix(kind))})
	}
	return out
}

// reminderHint says what a kind of reminder is about.
func reminderHint(kind string) string {
	switch kind {
	case "generic-secret":
		return "a random-looking value after a key, secret, token or password name"
	case "precise-amount":
		return "test data with more than 3 significant digits"
	case "file-type-not-allowed":
		return "a new file type in a private repository"
	case "stale-fake-data":
		return "fake data that does not match its manifest"
	}
	return "see check-push"
}

// unpushedBranches is what a push of every local branch of p sends to git's
// pre-push hook, or nothing when a remote-tracking ref has all their commits.
func unpushedBranches(ctx context.Context, p place) ([]privguard.PushRef, error) {
	env := privguard.ScrubbedGitEnv() // as check-push reads them
	newest, err := p.git(ctx, env, "rev-list", "--max-count=1", "--branches", "--not", "--remotes", "--")
	if err != nil || newest == "" {
		return nil, err
	}
	out, err := p.git(ctx, env, "for-each-ref", "--format=%(objectname) %(refname)", "refs/heads")
	if err != nil {
		return nil, err
	}
	var refs []privguard.PushRef
	for _, line := range strings.Split(out, "\n") {
		id, ref, _ := strings.Cut(line, " ")
		refs = append(refs, privguard.PushRef{LocalRef: ref, LocalID: id, RemoteRef: ref, RemoteID: strings.Repeat("0", len(id))})
	}
	return refs, nil
}
