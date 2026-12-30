package main

import "testing"

// The bound is one compilation; whoever raises it says why here.
func TestBinaryIsBuiltOnce(t *testing.T) {
	// covers: A3
	t.Parallel()
	first, second := newMachine(t), newMachine(t)
	builtProgram(t)
	if n := builds.Load(); n != 1 {
		t.Errorf("privguard was compiled %d times in one test process, want 1", n)
	}
	// Each machine has a program of its own, which runs.
	if first.program == second.program {
		t.Fatalf("two machines share the program %s", first.program)
	}
	first.install().want(t, "the program of the first", 0)
	second.install().want(t, "the program of the second", 0)
}
