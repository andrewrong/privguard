package privguard

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Commit is the metadata P4 checks.
type Commit struct {
	ID             string
	AuthorName     string
	AuthorEmail    string
	CommitterName  string
	CommitterEmail string
	Message        string

	// What CommitsInRange read besides: the other headers, and for a commit
	// in another encoding the fields above as they are written.
	headers signedText
	written *Commit
	// The noreply addresses of the taggers of merged tags.
	mergeTaggers []string
}

// CheckCommit applies P4: author and committer addresses must be noreply
// addresses, and names and message must pass the text rules, as must every
// other header of a commit that was read from a repository.
func (sc *Scanner) CheckCommit(c Commit) []Finding {
	id := "commit:" + c.ID
	out := sc.checkWritten(id, c)
	if c.written != nil {
		out = addNew(out, sc.checkWritten(id, *c.written))
	}
	for _, address := range c.mergeTaggers {
		out = addNew(out, sc.checkAddress(id, "tagger-email", address))
	}
	return append(out, sc.scanSigned(id+" header", c.headers)...)
}

// checkWritten judges the identities and the message of c.
func (sc *Scanner) checkWritten(id string, c Commit) []Finding {
	var out []Finding
	for _, e := range []struct{ kind, email string }{
		{"author-email", c.AuthorEmail}, {"committer-email", c.CommitterEmail},
	} {
		out = append(out, sc.checkAddress(id, e.kind, e.email)...)
	}
	for _, name := range []string{c.AuthorName, c.CommitterName} {
		for _, f := range sc.scanObject(id, name) {
			f.Kind, f.Rule = "name-"+f.Kind, RuleCommit
			out = append(out, f)
		}
	}
	return append(out, sc.scanObject(id+" message", blankOwnTrailers(c.Message))...)
}

// githubLocal is the part before the "@" of a noreply address of GitHub: an
// account name, behind the number of the account or not.
var githubLocal = regexp.MustCompile(`^(?:(\d+)\+)?[A-Za-z0-9-]+(?:\[bot\])?$`)

// checkAddress is P4 for the address of an identity, a finding of kind when it
// is no noreply address. One that is passes the identity rules whatever it
// holds, so its name part is searched for secrets, real values and the words of
// the owner, and its domain for the first two. An account name of GitHub is
// public: the words are not looked for in it.
func (sc *Scanner) checkAddress(id, kind, address string) []Finding {
	if !isNoreply(address) {
		return []Finding{{Rule: RuleCommit, Kind: kind, File: id}}
	}
	at := strings.LastIndexByte(address, '@')
	local, domain := address[:at], address[at+1:]
	secrets, words := sc.forAddress(false), sc.forAddress(true)
	var found []Finding
	if m := githubLocal.FindStringSubmatch(local); m != nil && strings.EqualFold(domain, "users.noreply.github.com") {
		found = addNew(secrets.scanObject(id, local), words.scanObject(id, m[1]))
	} else {
		found = words.scanObject(id, local)
	}
	found = append(found, secrets.scanObject(id, domain)...)
	for i := range found {
		found[i].Rule, found[i].Kind, found[i].Line = RuleCommit, "name-"+found[i].Kind, 0
	}
	return found
}

// forAddress is sc with the secret rules, the real values and, with words, the
// words of the owner. No marker counts.
func (sc *Scanner) forAddress(words bool) *Scanner {
	cp := *sc
	cp.noMarks, cp.rules = true, nil
	for _, r := range sc.rules {
		if r.secret || words && r.kind == KindTerm {
			cp.rules = append(cp.rules, r)
		}
	}
	return &cp
}

// ownTrailer is the "Step-Head: <sha>" trailer a squash-merge tool writes into
// its commits; a full object id there is not a secret and would otherwise be
// flagged as a value on every commit.
var ownTrailer = regexp.MustCompile(`^Step-Head: [0-9a-f]{40}$`)

// blankOwnTrailers empties those trailer lines, keeping line numbers.
func blankOwnTrailers(msg string) string {
	lines := strings.Split(msg, "\n")
	for i, l := range lines {
		if ownTrailer.MatchString(l) {
			lines[i] = ""
		}
	}
	return strings.Join(lines, "\n")
}

// CheckCommit is CheckCommit with the default rules.
func CheckCommit(c Commit) []Finding { return defaultScanner().CheckCommit(c) }

func isNoreply(email string) bool {
	if !strings.Contains(email, "@") {
		return false
	}
	return !notNoreply(email, 0, len(email))
}

// CommitsInRange lists the commits of "git log <rng>" in dir (for example
// "base..head"), read from their objects. git runs with a scrubbed
// environment: no user or system config, no inherited variables except PATH.
// A commit that cannot be read or parsed is an error.
func CommitsInRange(ctx context.Context, dir string, revs ...string) ([]Commit, error) {
	ids, err := gitOut(ctx, dir, append(append([]string{"log", "--no-show-signature", "--format=%H"}, revs...), "--")...)
	if err != nil {
		return nil, fmt.Errorf("privguard: git log %s: %w", strings.Join(revs, " "), err)
	}
	return readCommits(ctx, dir, strings.Fields(string(ids)))
}

// CheckRange runs CheckCommit on every commit of the range.
func (sc *Scanner) CheckRange(ctx context.Context, dir string, revs ...string) ([]Finding, error) {
	commits, err := CommitsInRange(ctx, dir, revs...)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range commits {
		out = append(out, sc.CheckCommit(c)...)
	}
	return out, nil
}

type gitDirKey struct{}

// withGitDir makes the git calls under ctx work on the repository gitDir names
// (as GIT_DIR does) instead of the one around their directory; "" changes
// nothing. It travels in ctx because every git call of one check needs it.
func withGitDir(ctx context.Context, gitDir string) context.Context {
	if gitDir == "" {
		return ctx
	}
	return context.WithValue(ctx, gitDirKey{}, gitDir)
}

type noLazyFetchKey struct{}

// withNoLazyFetch keeps the git calls under ctx off the network.
func withNoLazyFetch(ctx context.Context) context.Context {
	return context.WithValue(ctx, noLazyFetchKey{}, true)
}

// gitEnv is ScrubbedGitEnv with the repository of ctx.
func gitEnv(ctx context.Context) []string {
	env := ScrubbedGitEnv()
	if gitDir, ok := ctx.Value(gitDirKey{}).(string); ok {
		env = append(env, "GIT_DIR="+gitDir)
	}
	if ctx.Value(noLazyFetchKey{}) != nil {
		env = append(env, "GIT_NO_LAZY_FETCH=1")
	}
	return env
}

// ScrubbedGitEnv is the environment for git calls made by privguard.
func ScrubbedGitEnv() []string {
	return []string{"PATH=" + os.Getenv("PATH"), "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C", "GIT_NO_REPLACE_OBJECTS=1"}
}
