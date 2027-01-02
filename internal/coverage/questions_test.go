package coverage_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/andrewrong/privguard/internal/coverage"
)

// imageText is the type no question is asked about: privguard reads no text in
// images.
const imageText = "image-text"

// ran is one run of the embedded cases and its report.
type ran struct {
	set     coverage.Set
	results coverage.Results
	text    string
}

// evaluationOnce runs the embedded cases once for the tests that read them.
var evaluationOnce = sync.OnceValues(func() (ran, error) {
	var r ran
	var err error
	if r.set, err = coverage.Load(coverage.Files(), coverage.DefaultCatalog()); err != nil {
		return r, err
	}
	if r.results, err = r.set.Run(context.Background(), coverage.RealChecks()); err != nil {
		return r, err
	}
	var b strings.Builder
	err = coverage.Write(&b, r.set.Catalog, r.results)
	r.text = b.String()
	return r, err
})

func evaluation(t *testing.T) ran {
	t.Helper()
	r, err := evaluationOnce()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// cells are the cells of the catalog a question has to be asked about.
func cells(cat coverage.Catalog) []coverage.Cell {
	var out []coverage.Cell
	for _, typ := range cat.Types {
		for _, e := range cat.Exits {
			c := coverage.Cell{Type: typ.ID, Exit: e.ID}
			if typ.ID != imageText && cat.NotApplicable[c] == "" {
				out = append(out, c)
			}
		}
	}
	return out
}

// covers: A1
func TestQuestionsCoverEveryCell(t *testing.T) {
	t.Parallel()
	r := evaluation(t)
	for _, c := range cells(r.set.Catalog) {
		if !slices.ContainsFunc(r.set.Cases, func(q coverage.Case) bool {
			return !q.Normal && q.Type == c.Type && slices.Contains(q.Exits, c.Exit)
		}) {
			t.Errorf("no question for %s at %s", c.Type, c.Exit)
		}
	}
	if slices.ContainsFunc(r.set.Cases, func(q coverage.Case) bool { return q.Type == imageText }) {
		t.Error("a question about text in images")
	}
	// The whole row is untested with either setting, and the reason is given.
	row := "\n| 图片里的字 |" + strings.Repeat(" 没测 |", len(r.set.Catalog.Exits)) + "\n"
	if n := strings.Count(r.text, row); n != 2 {
		t.Errorf("%d untested rows for images, want 2", n)
	}
	if !strings.Contains(r.text, "图片里的字整行没测：程序不认图片里的字") {
		t.Error("no reason for the untested row")
	}
}

// covers: A3
func TestQuestionsMatchRecord(t *testing.T) {
	t.Parallel()
	r := evaluation(t)
	asked := map[string]bool{}
	for _, i := range r.results.Items {
		if i.Normal {
			continue
		}
		asked[i.Type+" "+i.Exit+" "+i.Profile] = true
		want := coverage.Outcome(i.Want)
		if i.Want == coverage.KnownMiss {
			want = coverage.Miss
		}
		if i.Err != "" || i.Got != want {
			t.Errorf("[%s] %s at %s: recorded %s, got %q %s", i.Profile, i.ID, i.Exit, i.Want, i.Got, i.Err)
		}
	}
	// Both settings hold every cell, so that none of them can turn unseen.
	for _, c := range cells(r.set.Catalog) {
		for _, p := range []string{coverage.Live, coverage.Full} {
			if !asked[c.Type+" "+c.Exit+" "+p] {
				t.Errorf("[%s] nothing recorded for %s at %s", p, c.Type, c.Exit)
			}
		}
	}
}
