package fake_test

import (
	"slices"
	"testing"
)

func TestFakeNumericIDsUseReservedRange(t *testing.T) {
	// covers: A1
	t.Parallel()
	in := `{"id":731,"accountId":88123,"order_no":[731,[4],88123.0],"ref":-731,"number":0,"acct":4,"total":731,"ids":731}`
	got := leaves(t, mustFake(t, in, 1))
	want := []string{"990000001", "990000002", "990000001", "990000003", "990000002", "990000004", "990000005", "990000003"}
	if ids := got[:len(want)]; !slices.Equal(ids, want) {
		t.Errorf("numeric IDs became %q, want %q", ids, want)
	}
	// The same number in a field that is no ID is faked as a number.
	for _, plain := range got[len(want):] {
		if len(plain) >= 9 {
			t.Errorf("a number that is no ID became %q", plain)
		}
	}
}

func TestFakeNumericIDsDoNotRevealLength(t *testing.T) {
	// covers: A2
	t.Parallel()
	short := mustFake(t, `{"id":7,"order_no":[12,7]}`, 1)
	long := mustFake(t, `{"id":700000000000,"order_no":[12000000000000001,700000000000]}`, 1)
	if short != long {
		t.Errorf("IDs of other lengths give other results:\n%s\n%s", short, long)
	}
	want := []string{"990000001", "990000002", "990000001"}
	if got := leaves(t, long); !slices.Equal(got, want) {
		t.Errorf("long IDs became %q, want %q", got, want)
	}
}
