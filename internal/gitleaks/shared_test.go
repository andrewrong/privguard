package gitleaks

import (
	"slices"
	"sync"
	"testing"
)

// madeUp is a line one blocking rule refuses, put together at run time, and
// what the rules are to find in it.
func madeUp() (string, []Match) {
	value := "gh" + "p_" + "q7Rk2mXv9LpT4wZs8NcB" + "1hJd6FgY3aQe5UoI"
	line := "value: " + value
	return line, []Match{{ID: "github-pat", Start: len(line) - len(value), End: len(line)}}
}

// covers: A1
func TestBuiltInRulesAreLoadedOnce(t *testing.T) {
	t.Parallel()
	first, second := load(t), load(t)
	if first.generic != second.generic || !slices.Equal(first.blocking, second.blocking) {
		t.Fatal("the rules are parsed again for a second set")
	}
	line, want := madeUp()
	for _, s := range []*Set{first, second} {
		if got := s.Blocking("a.txt", line); !slices.Equal(got, want) {
			t.Errorf("found %v, want %v", got, want)
		}
	}
	// What a caller does to its set does not reach the next one.
	ids := second.AllIDs()
	*first = Set{}
	if third := load(t); !slices.Equal(third.AllIDs(), ids) || !slices.Equal(third.Blocking("a.txt", line), want) {
		t.Error("a caller changed the shared rules")
	}
}

// covers: A2
func TestSharedRulesAreSafeConcurrently(t *testing.T) {
	t.Parallel()
	line, want := madeUp()
	advised := "client_" + "secret = \"" + "Zr8vQ2nL" + "x5Tm9KdW" + "\""
	const users = 8
	sets := make([]*Set, users)
	var wg sync.WaitGroup
	for i := range users {
		wg.Go(func() {
			s, err := Load()
			if err != nil {
				t.Error(err)
				return
			}
			sets[i] = s
			// Every rule is used by all at once, on its first use too.
			for _, r := range s.blocking {
				s.scan(r, "a.txt", line)
			}
			if got := s.WithKeywordsIn(line).Blocking("a.txt", line); !slices.Equal(got, want) {
				t.Errorf("found %v, want %v", got, want)
			}
			if !s.GenericOnly().Generic(advised) {
				t.Error("the advisory rule answers otherwise")
			}
		})
	}
	wg.Wait()
	for _, s := range sets {
		if s == nil || sets[0] == nil || s.generic != sets[0].generic {
			t.Fatal("the checkers do not share the rules")
		}
	}
}
