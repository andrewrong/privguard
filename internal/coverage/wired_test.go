package coverage_test

import (
	"context"
	"testing"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/coverage"
	"github.com/andrewrong/privguard/internal/review"
)

// covers: A6
func TestCoverageEveryExitIsWired(t *testing.T) {
	t.Parallel()
	fsys := files(oneCase("word", "contact", `["ask-zq", "vx-about-it"]`, `["zq", "vx"]`,
		"file, message, branch, push, pr, gate, review", "blocked"))
	// A branch name holds no space.
	fsys["cases/name.yaml"] = files(oneCase("stored-name", "vault-number", `["n-8642", "135.7"]`, `["8642", "135.7"]`,
		"branch, push", "{live: known_miss, full: blocked}"))["cases/some.yaml"]
	empty := map[string]func(*coverage.Checks){
		coverage.ExitFile: func(c *coverage.Checks) {
			c.File = func(*privguard.Scanner, string, []byte) []privguard.Finding { return nil }
		},
		coverage.ExitMessage: func(c *coverage.Checks) {
			c.Message = func(*privguard.Scanner, privguard.Commit) []privguard.Finding { return nil }
		},
		coverage.ExitBranch: func(c *coverage.Checks) {
			c.Branch = func(context.Context, privguard.PushCheck, string, []privguard.PushRef) error { return nil }
		},
		coverage.ExitPush: func(c *coverage.Checks) {
			c.Push = func(context.Context, privguard.PushCheck, string, []privguard.PushRef) error { return nil }
		},
		coverage.ExitPR: func(c *coverage.Checks) {
			c.PR = func(_ *privguard.Scanner, text string) ([]privguard.Finding, string) { return nil, text }
		},
		coverage.ExitGate: func(c *coverage.Checks) {
			c.Gate = func(context.Context, privguard.PushGate, string, string, string) error { return nil }
		},
		coverage.ExitReview: func(c *coverage.Checks) {
			c.Review = func(_ context.Context, _ review.Request, committed []coverage.Document) ([]coverage.Document, error) {
				return committed, nil
			}
		},
	}
	if len(empty) != len(coverage.DefaultCatalog().Exits) || len(empty) != 7 {
		t.Fatalf("%d exits", len(coverage.DefaultCatalog().Exits))
	}
	for exit, blank := range empty {
		t.Run(exit, func(t *testing.T) {
			t.Parallel()
			checks := coverage.RealChecks()
			blank(&checks)
			for _, i := range run(t, fsys, checks).Items {
				switch {
				case i.Err != "":
					t.Errorf("%s %s did not run: %s", i.ID, i.Exit, i.Err)
				case i.Profile != coverage.Full:
				case i.Exit == exit && i.Got != coverage.Miss:
					t.Errorf("%s at the empty %s: %q, want a miss", i.ID, i.Exit, i.Got)
				case i.Exit != exit && i.Got == coverage.Miss:
					t.Errorf("%s at %s: a miss", i.ID, i.Exit)
				}
			}
		})
	}
}
