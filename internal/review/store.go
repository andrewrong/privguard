package review

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/andrewrong/privguard/internal/homefile"
	"github.com/andrewrong/privguard/internal/newer"
)

const (
	stateVersion = 1
	stateSuffix  = ".json"
)

// state is the file <home>/review/<name>.json: how far a repository was read
// and what was found.
type state struct {
	Version  int       `json:"version"`
	Position Position  `json:"position"`
	Findings []Finding `json:"findings"`
	// Dismissed are the IDs of the findings the owner has dealt with.
	Dismissed []string `json:"dismissed,omitzero"`
	// Split are the pieces still to be asked about, from Position on, of a
	// batch that was answered badly.
	Split []piece `json:"split,omitzero"`
	// Unreviewed are the parts left out that the owner has not dealt with.
	Unreviewed []Unreviewed `json:"unreviewed,omitzero"`
}

// store keeps the state of one repository in the config directory.
type store struct {
	file string
	key  []byte // of the IDs
	// close lets the next run begin.
	close func()
	state
}

// openStore reads the state of the repository called name; without a file it
// is the one of a repository that was never read. The caller has to close the
// store: until then no other run of the same repository can open it.
func openStore(home, name string) (*store, error) {
	dir := filepath.Join(home, "review")
	unlock, err := homefile.Lock(dir) // makes the directory
	if err != nil {
		return nil, fmt.Errorf("the review directory: %w", err)
	}
	defer unlock()
	release, err := homefile.TryLock(filepath.Join(dir, name+".lock"))
	if errors.Is(err, homefile.ErrLocked) {
		return nil, fmt.Errorf("another review of %s is running", name)
	}
	if err != nil {
		return nil, fmt.Errorf("lock the review state of %s: %w", name, err)
	}
	s := &store{file: filepath.Join(dir, name+stateSuffix), close: release}
	if s.state, err = readState(s.file); err != nil {
		release()
		return nil, fmt.Errorf("read the review state of %s: %w", name, err)
	}
	if s.key, err = openKey(dir); err != nil {
		release()
		return nil, err
	}
	return s, nil
}

// openKey is the key in dir. It makes one only when no state holds an ID, a
// dismissed one included.
func openKey(dir string) ([]byte, error) {
	file := filepath.Join(dir, "key")
	key, err := homefile.ReadKey(file)
	if err != nil {
		return nil, fmt.Errorf("read review/key: %w", err)
	}
	if key != nil {
		return key, nil
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list the review directory: %w", homefile.WithoutPath(err))
	}
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), stateSuffix) {
			continue
		}
		s, err := readState(filepath.Join(dir, f.Name()))
		if errors.Is(err, newer.Err) {
			return nil, fmt.Errorf("read the review state of another repository: %w", err)
		}
		if err != nil || len(s.Findings)+len(s.Unreviewed)+len(s.Dismissed) > 0 {
			return nil, errors.New("there are findings but their key is missing: restore review/key")
		}
	}
	if key, err = homefile.CreateKey(file); err != nil {
		return nil, fmt.Errorf("write review/key: %w", err)
	}
	return key, nil
}

func readState(file string) (state, error) {
	empty := state{Version: stateVersion}
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return state{}, homefile.WithoutPath(err)
	}
	// Before the strict parse: a later format may have members of its own.
	if err := newer.JSON(data, stateVersion); err != nil {
		return state{}, err
	}
	var s state
	// An unknown member is of a later privguard; writing the file without it
	// would lose it.
	if json.Unmarshal(data, &s, json.RejectUnknownMembers(true)) != nil {
		return state{}, homefile.ErrDamaged
	}
	if s.Version != stateVersion {
		return state{}, errors.New("the file has an unknown version")
	}
	for i, f := range s.Findings {
		if s.Findings[i].File, err = decodeName(f.File); err != nil {
			return state{}, homefile.ErrDamaged
		}
		if !idRE.MatchString(f.ID) || reasons[f.Code] == "" || f.Line <= 0 {
			return state{}, homefile.ErrDamaged
		}
	}
	for i, u := range s.Unreviewed {
		if s.Unreviewed[i].File, err = decodeName(u.File); err != nil {
			return state{}, homefile.ErrDamaged
		}
		if !idRE.MatchString(u.ID) || causes[u.Cause] == "" || u.Line <= 0 || u.End < u.Line {
			return state{}, homefile.ErrDamaged
		}
	}
	if slices.ContainsFunc(s.Split, func(p piece) bool { return p.Lines <= 0 || p.Level <= 0 || p.Level > maxSplit }) {
		return state{}, homefile.ErrDamaged
	}
	if slices.ContainsFunc(s.Dismissed, func(id string) bool { return !idRE.MatchString(id) }) {
		return state{}, homefile.ErrDamaged
	}
	return s, nil
}

// add remembers what the model named; a line that is known stays as it is, and
// a dismissed one is left out.
func (s *store) add(found []suspicion) {
	for _, f := range found {
		id := lineID(s.key, f.block.path, f.line.raw)
		if slices.Contains(s.Dismissed, id) || slices.ContainsFunc(s.Findings, func(k Finding) bool { return k.ID == id }) {
			continue
		}
		s.Findings = append(s.Findings, Finding{ID: id, File: f.block.Name, Line: f.line.Number, Commit: f.block.Commit, Code: f.code})
	}
}

// save writes the state.
func (s *store) save() error {
	stored := s.state
	stored.Findings = slices.Clone(s.Findings)
	for i, f := range stored.Findings {
		stored.Findings[i].File = encodeName(f.File)
	}
	stored.Unreviewed = slices.Clone(s.Unreviewed)
	for i, u := range stored.Unreviewed {
		stored.Unreviewed[i].File = encodeName(u.File)
	}
	data, err := json.Marshal(stored, jsontext.WithIndent("  "))
	if err == nil {
		err = homefile.Replace(s.file, append(data, '\n'))
	}
	if err != nil {
		return fmt.Errorf("write the review state: %w", err)
	}
	return nil
}

// encodeName is the file name as the state holds it. Git allows any byte in a
// name and JSON only UTF-8, so another name is quoted like a Go string; one that
// starts with a quote is too, to tell them apart.
func encodeName(name string) string {
	if utf8.ValidString(name) && !strings.HasPrefix(name, `"`) {
		return name
	}
	return strconv.Quote(name)
}

// decodeName reverses encodeName.
func decodeName(stored string) (string, error) {
	if !strings.HasPrefix(stored, `"`) {
		return stored, nil
	}
	return strconv.Unquote(stored)
}
