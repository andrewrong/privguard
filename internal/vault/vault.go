// Package vault recognises real values without keeping them. A value is brought
// to one canonical writing and stored as a keyed fingerprint; the values a line
// of text may hold are fingerprinted the same way and compared.
//
// It has nothing to do with the root package's Config.Fingerprints, which
// exempt known findings.
package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// Value is a real value and what kind of value it is.
type Value struct {
	Category string // see ValidCategory, such as "account"
	Text     string // the value, however it is written
}

// Result counts the values given to Add. A value given twice counts once in
// Added.
type Result struct {
	Added   int // new in the vault
	Skipped int // not stored: too few digits, or not one number or id
}

// Vault is one named set of fingerprints. It is not safe for concurrent use;
// several Vaults, also of other processes, may use the same directory.
type Vault struct {
	dir, name string
	state
	seen map[string][]string // the categories of the values looked up
}

// state is what the files of a vault say.
type state struct {
	key       []byte                   // nil when no vault of the directory was ever written
	data      []byte                   // the fingerprint file
	refreshed time.Time                // the last refresh in data
	stored    map[fingerprint][]string // the categories of each, sorted
}

// ValidCategory reports whether category can name a kind of value: words of
// lower-case letters and digits joined by "-" or "_", with fewer digits than a
// stored value has, so that a category, kept in clear, is never such a value.
func ValidCategory(category string) bool {
	return categoryRE.MatchString(category) && countDigits(category) < minDigits
}

// Accepts reports whether Add stores text, and does not skip it.
func Accepts(text string) bool {
	_, ok := accepted(text)
	return ok
}

// accepted is the normalized writing of text when Add stores it.
func accepted(text string) (string, bool) {
	normalized, ok := normalize(text)
	return normalized, ok && len(runRE.FindAllStringIndex(text, maxRuns+1)) <= maxRuns
}

var (
	nameRE     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	categoryRE = regexp.MustCompile(`^` + categoryPattern + `$`)
)

// Open reads the vault called name in the config directory home. A vault that
// was never written is empty; Open creates nothing.
func Open(home, name string) (*Vault, error) {
	if !nameRE.MatchString(name) {
		return nil, errors.New("a vault name has only letters, digits, \".\", \"_\" and \"-\"")
	}
	dir := filepath.Join(home, "vault")
	st, err := load(dir, name)
	if err != nil {
		return nil, err
	}
	return &Vault{dir: dir, name: name, state: st, seen: map[string][]string{}}, nil
}

// Add stores the fingerprints of values, as a refresh made at now. The first
// Add in a config directory creates the key. After an error v is as before.
func (v *Vault) Add(now time.Time, values []Value) (Result, error) {
	for i, value := range values {
		if !ValidCategory(value.Category) { // not repeated: it may be a value
			return Result{}, fmt.Errorf("value %d: not a category", i+1)
		}
	}
	unlock, err := lock(v.dir)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	// Another writer may have added fingerprints since v was read.
	st, err := load(v.dir, v.name)
	if err != nil {
		return Result{}, err
	}
	if st.key == nil {
		if st.key, err = createKey(v.dir); err != nil {
			return Result{}, err
		}
	}
	res, added := st.addAll(values)
	st.data = appendRefresh(st.data, now, added)
	st.refreshed = now
	if err := replaceFile(filepath.Join(v.dir, v.name+fileSuffix), st.data); err != nil {
		return Result{}, fmt.Errorf("write the fingerprints of %s: %w", v.name, err)
	}
	v.state = st
	clear(v.seen)
	return res, nil
}

// addAll remembers values and returns the entries that are new.
func (s *state) addAll(values []Value) (Result, []entry) {
	var res Result
	var added []entry
	for _, value := range values {
		text, ok := accepted(value.Text)
		if !ok {
			res.Skipped++
			continue
		}
		if e := (entry{value.Category, s.sum(text)}); s.remember(e) {
			added = append(added, e)
		}
	}
	res.Added = len(added)
	return res, added
}

// remember reports whether e is new.
func (s *state) remember(e entry) bool {
	categories := s.stored[e.fp]
	i, known := slices.BinarySearch(categories, e.category)
	if !known {
		s.stored[e.fp] = slices.Insert(categories, i, e.category)
	}
	return !known
}

// sum is the fingerprint of a normalized value.
func (s *state) sum(text string) fingerprint {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(text))
	return fingerprint(mac.Sum(nil)[:fingerprintSize])
}

// LastRefresh is the time of the latest Add; false when there was none.
func (v *Vault) LastRefresh() (time.Time, bool) { return v.refreshed, !v.refreshed.IsZero() }

// Match returns the categories, sorted, of the stored values line holds.
func (v *Vault) Match(line string) []string {
	if len(v.stored) == 0 {
		return nil
	}
	var found []string
	for text := range candidates(line) {
		found = append(found, v.lookup(text)...)
	}
	slices.Sort(found)
	return slices.Compact(found)
}

// maxCached bounds the memory of a long scan.
const maxCached = 1 << 16

// lookup is the categories of a normalized value; a value that comes again is
// not fingerprinted again.
func (v *Vault) lookup(text string) []string {
	if categories, ok := v.seen[text]; ok {
		return categories
	}
	if len(v.seen) >= maxCached {
		clear(v.seen)
	}
	categories := v.stored[v.sum(text)]
	v.seen[text] = categories
	return categories
}
