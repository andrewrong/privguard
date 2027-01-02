package coverage_test

import (
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// covers: A1
func TestCoverageOutcome(t *testing.T) {
	t.Parallel()
	const value = "zq-value"
	for name, c := range map[string]struct {
		refused bool
		sent    string
		want    coverage.Outcome
	}{
		"refused":                   {true, "see " + value, coverage.Blocked},
		"sent without the value":    {false, "see [redacted:token]", coverage.Masked},
		"sent as it was, not found": {false, "see " + value, coverage.Miss},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := coverage.Judge(c.refused, c.sent, value); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// covers: A1
func TestCoverageMaskResidue(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ sent, value string }{
		"spaces put in":   {"[redacted:x] 86 42 13", "864213"},
		"commas put in":   {"total 864,213 left", "864213"},
		"dashes put in":   {"id 86-42-13", "864213"},
		"spaces taken":    {"id 864213", "86 42 13"},
		"all three mixed": {"id 86 4,2-13", "864213"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := coverage.Judge(false, c.sent, c.value); got != coverage.Miss {
				t.Errorf("got %q, want a miss", got)
			}
		})
	}
}
