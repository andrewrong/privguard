package vault

import (
	"strings"
	"sync"
)

// maxCached bounds the memory of a long scan: so many different values are
// remembered before the set forgets them and starts again.
const maxCached = 1 << 18

// Set finds the values of several vaults of one config directory in text. It
// is safe for concurrent use.
type Set struct {
	state
	mu       sync.Mutex // guards what follows
	computed int
	seen     map[string]bool // whether a normalized value is stored
}

// NewSet is the union of vaults, which share the key of their directory.
func NewSet(vaults ...*Vault) *Set {
	s := &Set{state: state{stored: map[fingerprint][]string{}}, seen: map[string]bool{}}
	for _, v := range vaults {
		if v.key != nil {
			s.key = v.key
		}
		for fp, categories := range v.stored {
			s.stored[fp] = categories
		}
	}
	return s
}

// Find is the spans [start,end) of line that hold a value. They may overlap.
func (s *Set) Find(line string) [][2]int {
	// Most lines have too few digits for any value.
	if len(s.stored) == 0 || countDigits(line) < minDigits {
		return nil
	}
	var spans [][2]int
	for text, span := range candidates(line) {
		if s.holds(text) {
			spans = append(spans, span)
		}
	}
	return spans
}

// Computed is how many fingerprints Find has computed.
func (s *Set) Computed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.computed
}

// holds reports whether a normalized value is stored. A value that comes again
// is not fingerprinted again; the lock is held so that this is also true of two
// goroutines that meet it at once.
func (s *Set) holds(text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if known, ok := s.seen[text]; ok {
		return known
	}
	if len(s.seen) >= maxCached {
		clear(s.seen)
	}
	s.computed++
	_, known := s.stored[s.sum(text)]
	s.seen[strings.Clone(text)] = known // text may be a part of a whole file
	return known
}
