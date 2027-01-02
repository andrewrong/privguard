package coverage_test

import (
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// What goes out at a pull request is the redacted text: it also hides what no
// finding names, such as the body of a key whose first line was cut off.
//
// covers: A3
func TestQuestionsMatchRecordOfRedactedText(t *testing.T) {
	t.Parallel()
	body := `"Zq9xZq9x", "Zq9xZq9x", "Zq9xZq9x", "Zq9xZq9x"`
	r := run(t, files("- {id: cut-key, type: secret, variant: newline, text: ["+body+
		`, "\n-----E", "ND PRIV", "ATE KEY-----"], value: [`+body+`], exits: [pr], want: masked}`+"\n"),
		coverage.RealChecks())
	for key, outcome := range got(t, r) {
		if outcome != coverage.Masked {
			t.Errorf("%s: %q, want masked", key, outcome)
		}
	}
}
