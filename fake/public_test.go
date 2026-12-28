package fake_test

import (
	"testing"

	"github.com/andrewrong/privguard/fake"
)

// A program outside the repository makes a sample and checks it later, with
// the exported API only.
func TestPublicAPI(t *testing.T) {
	// covers: A7
	t.Parallel()
	opt := fake.Options{Seed: 4, Keep: []string{"currency"}}
	data, meta, err := fake.WithManifest([]byte(`{"who":"Quillfeather","total":81234.5,"currency":"zqd"}`), opt)
	if err != nil || len(meta) == 0 {
		t.Fatalf("WithManifest: %v", err)
	}
	if err := fake.Check(data, fake.Options{Keep: opt.Keep}); err != nil {
		t.Fatalf("Check: %v of %s", err, data)
	}
}
