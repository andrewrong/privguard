package privguard

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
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
}

// CheckCommit applies P4: author and committer addresses must be noreply
// addresses, and names and message must pass the text rules.
func (sc *Scanner) CheckCommit(c Commit) []Finding {
	id := "commit:" + c.ID
	var out []Finding
	for _, e := range []struct{ kind, email string }{
		{"author-email", c.AuthorEmail}, {"committer-email", c.CommitterEmail},
	} {
		if !isNoreply(e.email) {
			out = append(out, Finding{Rule: RuleCommit, Kind: e.kind, File: id})
		}
	}
	for _, name := range []string{c.AuthorName, c.CommitterName} {
		for _, f := range sc.ScanText(id, name) {
			f.Kind, f.Rule = "name-"+f.Kind, RuleCommit
			out = append(out, f)
		}
	}
	return append(out, sc.ScanText(id+" message", blankOwnTrailers(c.Message))...)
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
// "base..head"). git runs with a scrubbed environment: no user or system
// config, no inherited variables except PATH.
func CommitsInRange(ctx context.Context, dir string, revs ...string) ([]Commit, error) {
	const sep, end = "\x1f", "\x1e"
	format := strings.Join([]string{"%H", "%an", "%ae", "%cn", "%ce", "%B"}, sep) + end
	cmd := exec.CommandContext(ctx, "git", append(append([]string{"log", "--format=" + format}, revs...), "--")...)
	cmd.Dir = dir
	cmd.Env = gitEnv(ctx)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("privguard: git log %s: %v: %s", strings.Join(revs, " "), err, strings.TrimSpace(stderr.String()))
	}
	var out []Commit
	for _, rec := range strings.Split(string(raw), end) {
		rec = strings.TrimLeft(rec, "\n")
		if rec == "" {
			continue
		}
		f := strings.SplitN(rec, sep, 6)
		if len(f) != 6 {
			return nil, fmt.Errorf("privguard: unexpected git log record")
		}
		out = append(out, Commit{ID: f[0], AuthorName: f[1], AuthorEmail: f[2],
			CommitterName: f[3], CommitterEmail: f[4], Message: strings.TrimRight(f[5], "\n")})
	}
	return out, nil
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
