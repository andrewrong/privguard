package exam

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// clone copies the parts of a case that a test changes.
func clone(c Case) Case {
	c.Base, c.Commits, c.Tags = slices.Clone(c.Base), slices.Clone(c.Commits), slices.Clone(c.Tags)
	for i := range c.Commits {
		c.Commits[i].Files = slices.Clone(c.Commits[i].Files)
	}
	return c
}

// broken takes the exam as a program would that judges other than it should:
// the cases of op that change touches, changed by it, with the hits still
// expected. It returns what the exam reports.
func broken(t *testing.T, op string, change func(*Case) bool) []string {
	t.Helper()
	all := embedded(t)
	set := Set{Pin: all.Pin, Reserved: all.Reserved}
	for _, c := range all.Cases {
		if c = clone(c); c.Op == op && change(&c) {
			set.Cases = append(set.Cases, c)
		}
	}
	if len(set.Cases) == 0 {
		return nil
	}
	report, err := set.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return report.Problems
}

// notices fails unless one of the problems matches pattern.
func notices(t *testing.T, problems []string, pattern string) {
	t.Helper()
	re := regexp.MustCompile(pattern)
	if !slices.ContainsFunc(problems, re.MatchString) {
		t.Errorf("no problem matches %q:\n%s", pattern, strings.Join(problems, "\n"))
	}
}

// eachCommit changes the commits of a case and reports whether one changed.
func eachCommit(change func(*Commit) bool) func(*Case) bool {
	return func(c *Case) bool {
		changed := false
		for i := range c.Commits {
			changed = change(&c.Commits[i]) || changed
		}
		return changed
	}
}

func drop(s *Str) bool {
	had := *s != ""
	*s = ""
	return had
}

// covers: A1
func TestExamCatchesSkippedInputs(t *testing.T) {
	skipped := map[string]struct {
		change  func(*Case) bool
		missing string
	}{
		"words list": {func(c *Case) bool {
			had := c.Words != nil
			c.Words = nil
			return had
		}, `missing: P2 owner-literal a\.txt:`},
		"fingerprint store": {func(c *Case) bool {
			had := c.Vault != nil
			c.Vault = nil
			return had
		}, `missing: P2 real-data a\.txt:`},
		"commit message": {eachCommit(func(c *Commit) bool { return drop(&c.Message) }), `missing: \S+ \S+ commit message:`},
		"author name":    {eachCommit(func(c *Commit) bool { return drop(&c.Author) }), `missing: P4 name-\S+ commit:`},
		"committer name": {eachCommit(func(c *Commit) bool { return drop(&c.Committer) }), `missing: P4 name-\S+ commit:`},
		"tag message": {func(c *Case) bool {
			changed := false
			for i := range c.Tags {
				changed = drop(&c.Tags[i].Message) || changed
			}
			return changed
		}, `missing: \S+ \S+ tag:v1 message`},
	}
	for _, op := range []string{opPush, opScan} {
		for name, s := range skipped {
			t.Run(op+" "+name, func(t *testing.T) {
				notices(t, broken(t, op, s.change), s.missing)
			})
		}
	}
	// Only a push names a ref; an address is not all a ref name can hold.
	t.Run("push ref name", func(t *testing.T) {
		notices(t, broken(t, opPush, func(c *Case) bool { return drop(&c.Ref) }), `missing: P2 ref-owner-literal `)
	})
}
