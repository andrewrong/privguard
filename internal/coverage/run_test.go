package coverage_test

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/andrewrong/privguard/internal/coverage"
)

// settings are the invented words and stored values of the tests.
const settings = `words: [["zq", "vx"]]
vault: [["8642", "135.7"]]
`

// files are cases as the evaluation reads them.
func files(cases ...string) fstest.MapFS {
	return fstest.MapFS{
		"settings.yaml":   {Data: []byte(settings)},
		"cases/some.yaml": {Data: []byte(strings.Join(cases, ""))},
	}
}

// oneCase is a case of the given type that goes through exits and is recorded
// as want. text and value are lists of fragments.
func oneCase(id, typ, text, value, exits, want string) string {
	return "- {id: " + id + ", type: " + typ + ", variant: plain, text: " + text + ", value: " + value +
		", exits: [" + exits + "], want: " + want + "}\n"
}

func run(t *testing.T, fsys fstest.MapFS, checks coverage.Checks) coverage.Results {
	t.Helper()
	set, err := coverage.Load(fsys, coverage.DefaultCatalog())
	if err != nil {
		t.Fatal(err)
	}
	results, err := set.Run(context.Background(), checks)
	if err != nil {
		t.Fatal(err)
	}
	return results
}

// got is the outcome of every case by "id exit profile".
func got(t *testing.T, r coverage.Results) map[string]coverage.Outcome {
	t.Helper()
	out := map[string]coverage.Outcome{}
	for _, i := range r.Items {
		if i.Err != "" {
			t.Errorf("%s %s %s did not run: %s", i.ID, i.Exit, i.Profile, i.Err)
		}
		out[i.ID+" "+i.Exit+" "+i.Profile] = i.Got
	}
	return out
}

// covers: A5
func TestCoverageProfiles(t *testing.T) {
	t.Parallel()
	r := run(t, files(
		oneCase("stored", "vault-number", `["total 8642", "135.7 in all"]`, `["8642", "135.7"]`, "file, message, pr", "blocked"),
		oneCase("word", "contact", `["ask zq", "vx about it"]`, `["zq", "vx"]`, "file, message, pr", "blocked"),
	), coverage.RealChecks())
	outcomes := got(t, r)
	for key, want := range map[string]coverage.Outcome{
		"stored file live": coverage.Miss, "stored file full": coverage.Blocked,
		"stored message live": coverage.Miss, "stored message full": coverage.Blocked,
		"stored pr live": coverage.Miss, "stored pr full": coverage.Masked,
		"word file live": coverage.Blocked, "word file full": coverage.Blocked,
		"word message live": coverage.Blocked, "word pr live": coverage.Masked,
	} {
		if outcomes[key] != want {
			t.Errorf("%s: got %q, want %q", key, outcomes[key], want)
		}
	}
}

// A file name in a commit message or a pull request text is on a line of that
// text and is judged there, as any other value.
//
// covers: A1
func TestCoverageOutcomeOfFileNameInText(t *testing.T) {
	t.Parallel()
	outcomes := got(t, run(t, files(
		oneCase("name", "filename", `["ask-zq", "vx.txt"]`, `["zq", "vx"]`, "message, pr, push", "blocked"),
	), coverage.RealChecks()))
	for key, want := range map[string]coverage.Outcome{
		"name push live":    coverage.Blocked,
		"name message live": coverage.Blocked,
		"name pr live":      coverage.Masked,
	} {
		if outcomes[key] != want {
			t.Errorf("%s: got %q, want %q", key, outcomes[key], want)
		}
	}
}

// A second document in a file of cases or settings would be left out without a
// word: it is an error.
//
// covers: A4
func TestCoverageExitCodesSecondDocument(t *testing.T) {
	t.Parallel()
	first := oneCase("word", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file", "blocked")
	second := oneCase("more", "contact", `["zq", "vx"]`, `["zq", "vx"]`, "file", "blocked")
	for name, fsys := range map[string]fstest.MapFS{
		"cases":        files(first, "---\n", second),
		"broken cases": files(first, "---\n", "- {id: [\n"),
		"settings": {
			"settings.yaml":   {Data: []byte(settings + "---\n" + settings)},
			"cases/some.yaml": {Data: []byte(first)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out, errs strings.Builder
			if code := coverage.Main(context.Background(), fsys, coverage.RealChecks(), &out, &errs); code != 2 {
				t.Errorf("exit code %d, want 2\n%s%s", code, out.String(), errs.String())
			}
			if said := out.String() + errs.String(); strings.Contains(said, "zqvx") {
				t.Errorf("a value is printed:\n%s", said)
			}
		})
	}
}
