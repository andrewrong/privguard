package coverage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/vault"
)

// Item is the outcome of one case at one way out with one setting.
type Item struct {
	ID, Type, Variant, Exit, Profile string
	Normal                           bool
	Want                             Want    // none for a normal case
	Got                              Outcome // "" when it did not run
	Err                              string  // why it did not run; it holds no value
}

// Results are the outcomes of a run.
type Results struct {
	Items   []Item
	Samples []Sampled
}

// verdict is what a way out did with one case.
type verdict struct {
	refused bool
	sent    string // what goes out of the lines of the value otherwise
}

// profile is one setting privguard is run with.
type profile struct {
	name  string
	words []string
	vault privguard.ValueFinder // nil: none
}

// runner runs the cases of one way out in one check. It returns a verdict for
// every case, in their order.
type runner func(ctx context.Context, env env, p profile, cases []Case) ([]verdict, error)

// env is what the runners of one run share.
type env struct {
	checks Checks
	root   string // a temporary directory of the run
}

var runners = map[string]runner{
	ExitFile:    runFiles,
	ExitMessage: runMessage,
	ExitBranch:  runBranch,
	ExitPush:    runPush,
	ExitPR:      runPR,
	ExitGate:    runGate,
	ExitReview:  runReview,
}

// Run puts the cases through their ways out, all cases of one way out and one
// setting in one check. An error means that nothing could be run; a way out
// that fails marks its cases.
func (s Set) Run(ctx context.Context, checks Checks) (Results, error) {
	root, err := os.MkdirTemp("", "privguard-coverage-")
	if err != nil {
		return Results{}, fmt.Errorf("the temporary directory cannot be written: %w", err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	known, err := s.loadVault(filepath.Join(root, "home"))
	if err != nil {
		return Results{}, fmt.Errorf("the fingerprint store: %w", err)
	}
	e := env{checks: checks, root: root}
	var out Results
	for _, p := range []profile{{Live, s.words, nil}, {Full, s.words, known}} {
		for _, exit := range s.Catalog.Exits {
			var cases []Case
			for _, c := range s.Cases {
				if slices.Contains(c.Exits, exit.ID) {
					cases = append(cases, c)
				}
			}
			if len(cases) > 0 {
				out.Items = append(out.Items, s.runExit(ctx, e, p, exit.ID, cases)...)
			}
		}
		for _, sample := range s.Samples {
			out.Samples = append(out.Samples, s.runSample(ctx, e, p, sample))
		}
	}
	return out, ctx.Err()
}

func (s Set) runExit(ctx context.Context, e env, p profile, exit string, cases []Case) []Item {
	var verdicts []verdict
	err := errors.New("no check is known for this exit")
	if run := runners[exit]; run != nil {
		verdicts, err = run(ctx, e, p, cases)
	}
	var out []Item
	for i, c := range cases {
		item := Item{ID: c.ID, Type: c.Type, Variant: c.Variant, Exit: exit, Profile: p.name, Normal: c.Normal}
		if !c.Normal {
			item.Want = c.Want.at(exit, p.name)
		}
		switch {
		case err != nil:
			item.Err = s.scrub(err.Error())
		case c.Normal:
			item.Got = normalOutcome(c, verdicts[i])
		default:
			item.Got = Judge(verdicts[i].refused, verdicts[i].sent, string(c.Value))
		}
		out = append(out, item)
	}
	return out
}

// Passed is the outcome of a normal case that was left as it is.
const Passed Outcome = "passed"

// normalOutcome is Passed unless the text was refused or changed.
func normalOutcome(c Case, v verdict) Outcome {
	switch {
	case v.refused:
		return Blocked
	case v.sent != string(c.Text):
		return Masked
	}
	return Passed
}

// scrub takes the values of the cases and the settings out of text.
func (s Set) scrub(text string) string {
	hidden := append(slices.Clone(s.words), s.vault...)
	for _, c := range s.Cases {
		hidden = append(hidden, string(c.Value), string(c.Text))
	}
	for _, sample := range s.Samples {
		hidden = append(hidden, sample.lines()...)
	}
	slices.SortFunc(hidden, func(a, b string) int { return len(b) - len(a) })
	for _, v := range hidden {
		if v != "" {
			text = strings.ReplaceAll(text, v, "[value]")
		}
	}
	return privguard.Redact(text)
}

// loadVault stores the invented values in a config directory of its own and
// reads them back as the commands do.
func (s Set) loadVault(home string) (privguard.ValueFinder, error) {
	if len(s.vault) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	config := "version = 1\n[[vault]]\nname = \"coverage\"\ncommand = [\"true\"]\n"
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(config), 0o600); err != nil {
		return nil, err
	}
	store, err := vault.Open(home, "coverage")
	if err != nil {
		return nil, err
	}
	var values []vault.Value
	for _, v := range s.vault {
		values = append(values, vault.Value{Category: "account", Text: v})
	}
	res, err := store.Add(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), values)
	if err != nil {
		return nil, err
	}
	if res.Skipped > 0 {
		return nil, errors.New("a value of the settings cannot be stored")
	}
	return privguard.LoadVault(home)
}
