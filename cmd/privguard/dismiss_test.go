package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var findingID = regexp.MustCompile(`\[([0-9a-f]{8})\]`)

// flaggedLine reviews the newRepo content, whose one line the model names, and
// returns the ID of that finding.
func flaggedLine(t *testing.T, m model) string {
	t.Helper()
	m.says("flag", "one\tother\n")
	got := m.review()
	got.want(t, "first", 1, "a.txt@")
	id := findingID.FindStringSubmatch(got.out)
	if id == nil {
		t.Fatalf("no ID in\n%s", got.out)
	}
	return id[1]
}

// dismiss runs "review dismiss" in the repository.
func (m model) dismiss(ids ...string) result {
	m.t.Helper()
	return invoke(m.t, m.repo, "", nil, append([]string{"review", "dismiss", "--home", m.home}, ids...)...)
}

// covers: A1
func TestReviewDismissSilencesFinding(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	id := flaggedLine(t, m)
	m.dismiss(id).want(t, "dismiss", 0, id)
	got := m.review()
	got.want(t, "after", 0)
	if got.out != "" {
		t.Errorf("still says:\n%s", got.out)
	}
}

// covers: A5
func TestReviewDismissStoresNoText(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	commit(t, m.repo, "b.txt", "ask Quillfeather\n")
	m.says("flag", "Quillfeather\tperson\n")
	id := findingID.FindStringSubmatch(m.review().out)
	if id == nil {
		t.Fatal("nothing was found")
	}
	m.dismiss(id[1]).want(t, "dismiss", 0)
	var s struct {
		Findings  []any
		Dismissed []string
	}
	state := m.state()
	if err := json.Unmarshal([]byte(state), &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Findings) != 0 || !slices.Equal(s.Dismissed, []string{id[1]}) {
		t.Errorf("the ID is not on the list of the dismissed:\n%s", state)
	}
	if strings.Contains(state, "Quillfeather") {
		t.Errorf("the state holds the text:\n%s", state)
	}
}

// covers: A2
func TestReviewDismissSurvivesLineMove(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.dismiss(flaggedLine(t, m)).want(t, "dismiss", 0)
	commit(t, m.repo, "a.txt", "new\nnew\none\n")
	m.says("flag", "one\taccount\n")
	calls := m.calls()
	got := m.review("--full")
	got.want(t, "moved, another code", 0)
	if got.out != "" || m.calls() != calls+1 {
		t.Errorf("%d new calls, says:\n%s", m.calls()-calls, got.out)
	}
}

// covers: A3
func TestReviewDismissedLineChangedIsReported(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	old := flaggedLine(t, m)
	m.dismiss(old).want(t, "dismiss", 0)
	commit(t, m.repo, "a.txt", "one more\n")
	got := m.review()
	got.want(t, "changed", 1, "a.txt@"+short(t, m.repo, "HEAD")+":1: other")
	if id := findingID.FindStringSubmatch(got.out); id == nil || id[1] == old {
		t.Errorf("the changed line has no ID of its own:\n%s", got.out)
	}
}

// covers: A4
func TestReviewDismissUnknownID(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	id := flaggedLine(t, m)
	state := m.state()
	unknown := "00000000"
	if id == unknown {
		unknown = "11111111"
	}
	for name, ids := range map[string][]string{
		"alone":            {unknown},
		"after a good one": {id, unknown},
		"not an ID":        {id, "Quillfeather"},
	} {
		got := m.dismiss(ids...)
		got.want(t, name, 2, "not the ID of a finding")
		if got.out != "" || m.state() != state {
			t.Errorf("%s: says %q, state\n%s", name, got.out, m.state())
		}
	}
	m.dismiss(id).want(t, "known", 0)
	state = m.state()
	m.dismiss(id, id).want(t, "dismissed before", 0)
	if m.state() != state {
		t.Errorf("dismissing again changed the state to\n%s", m.state())
	}
}

// A new key would make every dismissed line a new one.
func TestReviewRefusesLostKeyWithDismissals(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	m.dismiss(flaggedLine(t, m)).want(t, "dismiss", 0)
	if err := os.Remove(filepath.Join(m.home, "review", "key")); err != nil {
		t.Fatal(err)
	}
	m.review("--full").want(t, "lost", 2, "review/key")
}
