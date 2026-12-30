package main

import "testing"

func TestSelftestIsIsolated(t *testing.T) {
	// The whole exam passes for a hostile user, runs no hook of theirs and
	// leaves nothing behind.
	wholeSelftest(t).want(t, "the whole exam", 0)

	files := examOf(t, smallCases)
	plain := selftestOf(t.TempDir(), files, nil)
	plain.want(t, "without settings", 0)
	u := hostile(t)
	if r := selftestOf(u.dir, files, u.env); r != plain {
		t.Errorf("with the user's settings: %+v, without: %+v", r, plain)
	}
	u.untouched(t)
}
