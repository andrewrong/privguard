package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	githubAPI     = "https://api.github.com/repos/"
	githubTimeout = 10 * time.Second // of one request
	maxAnswer     = 1 << 20          // the bytes read of one answer
	maxRedirects  = 5
)

// github says whether outsiders can see the repositories that are pushed to,
// and adds that to the section of each repository. Each repository on GitHub is
// asked about once: first those registered as private anywhere, then those
// registered as public, then the others.
func (e examination) github(ctx context.Context, repos []repository, sections []section) {
	to := make([]pushed, len(repos)) // by the repository
	ranks := map[string]int{}        // by the key of a name
	var order []string               // the names, as first written
	for i, r := range repos {
		if r.err != nil {
			continue
		}
		rank := rankOf(e.registered[r.common])
		to[i] = e.pushedTo(ctx, r.places[0])
		for _, name := range to[i].names {
			known, ok := ranks[key(name)]
			if !ok {
				order = append(order, name)
			}
			if !ok || rank < known {
				ranks[key(name)] = rank
			}
		}
	}
	slices.SortStableFunc(order, func(a, b string) int { return ranks[key(a)] - ranks[key(b)] })
	found := e.ask(ctx, order)
	for i, r := range repos {
		entries := e.registered[r.common]
		for _, name := range to[i].names {
			sections[i].judge(name, entries, found[key(name)])
		}
		if why := to[i].untold; why != "" {
			sections[i].add(unchecked(entries), "GitHub: not checked: %s", why)
		}
	}
}

// key is the same for every way to write a name: GitHub ignores the case.
func key(name string) string { return strings.ToLower(name) }

// rankOf says how urgent it is to ask about a repository registered as entries
// say: the smaller, the sooner.
func rankOf(entries []repoConfig) int {
	switch {
	case registeredPrivate(entries):
		return 0
	case len(entries) > 0:
		return 1
	}
	return 2
}

func registeredPrivate(entries []repoConfig) bool {
	return slices.ContainsFunc(entries, func(r repoConfig) bool { return r.Visibility == private })
}

// ask asks GitHub about the names, in their order, until it limits the rate.
// The result is by the key of a name.
func (e examination) ask(ctx context.Context, names []string) map[string]sight {
	found := map[string]sight{}
	var limited sight // once set, nothing more is asked
	for _, name := range names {
		what := limited
		if !what.limited {
			what = e.visibility(ctx, name)
		}
		if what.limited {
			limited = what
		}
		found[key(name)] = what
	}
	return found
}

// unchecked is the level of what could not be asked: it counts only for a
// registered repository.
func unchecked(entries []repoConfig) level {
	if len(entries) > 0 {
		return unknown
	}
	return hint
}

// sight is what GitHub tells anybody about a repository.
type sight struct {
	seen    bool   // outsiders can see it
	untold  string // why nothing is known; empty when GitHub told
	limited bool   // GitHub answers no more requests for now
}

// judge adds what the sight of name means for a repository registered as
// entries say.
func (s *section) judge(name string, entries []repoConfig, what sight) {
	registered := len(entries) > 0
	asPrivate := registeredPrivate(entries)
	var l level
	var text string
	switch {
	case what.untold != "":
		l, text = unchecked(entries), "not checked: "+what.untold
	case what.seen && !registered:
		l, text = hint, "outsiders can see it"
	case what.seen && asPrivate:
		l, text = problem, "outsiders can see it, though it is registered as private"
	case what.seen:
		l, text = fine, "outsiders can see it, as registered public"
	case asPrivate:
		l, text = fine, "outsiders cannot see it (404), as registered private; a 404 says no more than that"
	default:
		l, text = hint, "outsiders cannot see it, or it does not exist"
	}
	s.add(l, "GitHub %s: %s", name, text)
}

// visibility asks GitHub, as anybody may, for the repository name. The reasons
// it gives hold nothing of the answer or of the error.
func (e examination) visibility(ctx context.Context, name string) sight {
	ctx, cancel := e.withTimeout(ctx, githubTimeout)
	defer cancel()
	const failed = "the request failed or timed out"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubAPI+name, nil)
	if err != nil {
		return sight{untold: failed}
	}
	req.Header.Set("User-Agent", "privguard") // it says nothing about the user
	req.Header.Set("Accept", "application/vnd.github+json")
	// No cookie jar and no netrc: nothing of the user goes along.
	client := &http.Client{Transport: e.transport, CheckRedirect: sameHost}
	res, err := client.Do(req)
	if err != nil {
		return sight{untold: failed}
	}
	defer res.Body.Close()
	if rateLimited(res) {
		return sight{untold: "GitHub's rate limit is reached", limited: true}
	}
	switch res.StatusCode {
	case http.StatusOK:
		return readAnswer(res.Body)
	case http.StatusNotFound:
		return sight{}
	}
	return sight{untold: fmt.Sprintf("GitHub answered with status %d", res.StatusCode)}
}

// sameHost follows a redirect only to the host that was asked first; any other
// is the answer.
func sameHost(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != via[0].URL.Scheme || req.URL.Host != via[0].URL.Host || len(via) > maxRedirects {
		return http.ErrUseLastResponse
	}
	return nil
}

// rateLimited reports a refusal that the headers say is one of the rate limit.
func rateLimited(res *http.Response) bool {
	refused := res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusTooManyRequests
	return refused && (res.Header.Get("X-Ratelimit-Remaining") == "0" || res.Header.Get("Retry-After") != "")
}

// readAnswer reads a repository GitHub shows. It shows outsiders only public
// ones, so one that does not say it is not private cannot be relied on.
func readAnswer(r io.Reader) sight {
	var body struct {
		Private *bool `json:"private"`
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxAnswer))
	if err != nil || json.Unmarshal(raw, &body) != nil || body.Private == nil || *body.Private {
		return sight{untold: "the answer of GitHub cannot be read"}
	}
	return sight{seen: true}
}
