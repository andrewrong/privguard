package fake_test

import (
	"slices"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

func TestFakeKeepsZeroAndNull(t *testing.T) {
	// covers: A6
	t.Parallel()
	// A sign is not kept, and a zero written with room for digits (an
	// exponent, separators, a long tail) is written plainly.
	in := `{"a":0,"b":0.0,"c":0.00,"d":-0,"e":-0.00,"f":"0","g":"0.00","h":"+0","i":null,"j":[0,null,"0.0"],` +
		`"password":0,"k":0e81234567,"l":"0,000","m":"0e5","id":0,"order_no":"0"}`
	want := []string{"0", "0.0", "0.00", "0", "0.00", "0", "0.00", "0", "null", "0", "null", "0.0",
		"0", "0.0", "0", "0.0", "990000001"}
	for seed := range int64(10) {
		out := mustFake(t, in, seed)
		got := leaves(t, out)
		if !slices.Equal(got[:len(want)], want) {
			t.Fatalf("seed %d: %q, want %q and a code", seed, got, want)
		}
		types, wantTypes := tokens(t, out, false), tokens(t, in, false)
		if !slices.Equal(types, wantTypes) {
			t.Errorf("types changed:\n got %q\nwant %q", types, wantTypes)
		}
		if err := fake.Check([]byte(out), fake.Options{}); err != nil {
			t.Errorf("Check: %v of %s", err, out)
		}
	}
	// A string in a password field is a password, zero or not.
	if got := leaves(t, mustFake(t, `{"pwd":"0"}`, 1))[0]; got == "0" {
		t.Errorf("a password stayed %q", got)
	}
}
