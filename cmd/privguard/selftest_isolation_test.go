package main

import (
	"path/filepath"
	"testing"
)

// covers: A8
func TestSelftestIsIsolated(t *testing.T) {
	// The whole exam passes as a hostile user.
	wholeSelftest(t).want(t, "the whole exam", 0)

	// And a user's settings change nothing of what is said.
	files, err := smallExams(repoCases)
	if err != nil {
		t.Fatal(err)
	}
	plain := selftestOf(t.TempDir(), files, nil)
	plain.want(t, "without settings", 0)

	user, ran := hostile(t)
	temp, dir := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", temp)
	r := selftestOf(dir, files, map[string]string{"GIT_DIR": filepath.Join(user, "nowhere")})
	if r != plain {
		t.Errorf("with the user's settings: %+v, without: %+v", r, plain)
	}
	leftNothing(t, ran, temp, dir)
}
