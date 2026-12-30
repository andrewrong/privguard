package exam

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/gitleaks"
	"github.com/andrewrong/privguard/internal/vault"
)

// Report is the outcome of a run.
type Report struct {
	Exams int
	// Sampled and Unsampled are the gitleaks rules with and without a case
	// that the rule must hit.
	Sampled, Unsampled []string
	// Problems says what differs from the exam; none means all passed. No
	// line holds input of a case.
	Problems []string
}

// Run takes the exam. An error means that it could not be taken. Everything it
// writes is in a temporary directory of its own, removed before it returns.
func (s Set) Run(ctx context.Context) (Report, error) {
	report := Report{Exams: len(s.Cases)}
	if _, err := exec.LookPath("git"); err != nil {
		return report, errors.New("git is not installed")
	}
	root, err := os.MkdirTemp("", "privguard-selftest-")
	if err != nil {
		return report, fmt.Errorf("the temporary directory cannot be written: %w", err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	repos := newTemplates(root)
	for i, c := range s.Cases {
		got, err := c.hits(ctx, repos, filepath.Join(root, fmt.Sprint(i)))
		// A text case starts no command that the interrupt would end.
		if ctx.Err() != nil {
			return report, errors.New("interrupted")
		}
		if err != nil {
			return report, fmt.Errorf("exam %s: %s", c.ID, privguard.Redact(err.Error()))
		}
		report.Problems = append(report.Problems, c.differences(got)...)
	}
	gl, err := gitleaks.Load()
	if err != nil {
		return report, err
	}
	report.Problems = append(report.Problems, s.Pin.differences(gl.AllIDs())...)
	report.Problems = append(report.Problems, s.Reserved.differences()...)
	sampled := s.sampled(gl)
	for _, id := range gl.AllIDs() {
		if sampled[id] {
			report.Sampled = append(report.Sampled, id)
		} else {
			report.Unsampled = append(report.Unsampled, id)
		}
	}
	slices.Sort(report.Sampled)
	slices.Sort(report.Unsampled)
	return report, nil
}

// sampled are the gitleaks rules some case must be hit by. The kind of a hit
// is not enough: a rule of the program has the name of a gitleaks rule too, so
// the gitleaks rule itself has to match a line of the case.
func (s Set) sampled(gl *gitleaks.Set) map[string]bool {
	out := map[string]bool{}
	for _, c := range s.Cases {
		wanted := map[string]bool{}
		for _, h := range c.Want {
			wanted[h.Kind] = true
		}
		for path, lines := range c.inputs() {
			for _, line := range lines {
				for _, m := range gl.Blocking(path, line) {
					out[m.ID] = out[m.ID] || wanted[m.ID]
				}
				// The advisory rule reports under a kind of its own.
				if wanted["generic-secret"] && gl.Generic(line) {
					out["generic-api-key"] = true
				}
			}
		}
	}
	return out
}

// inputs are the lines of the case by the file they are in; "" is no file.
func (c Case) inputs() map[string][]string {
	out := map[string][]string{"": texts(c.Lines)}
	for _, commit := range slices.Concat(c.Base, c.Commits) {
		out[""] = append(out[""], strings.Split(string(commit.Message), "\n")...)
		for _, f := range commit.Files {
			out[string(f.Path)] = append(out[string(f.Path)], texts(f.Lines)...)
		}
	}
	for _, t := range c.Tags {
		out[""] = append(out[""], strings.Split(string(t.Message), "\n")...)
	}
	return out
}

// hits takes one case in the directory dir, which it may create.
func (c Case) hits(ctx context.Context, repos *templates, dir string) ([]Hit, error) {
	var known privguard.ValueFinder
	if len(c.Vault) > 0 {
		v, err := c.loadVault(dir + "-home")
		if err != nil {
			return nil, err
		}
		known = v
	}
	switch c.Op {
	case opText:
		return c.text(known)
	case opScan:
		return c.scan(ctx, repos, dir, known)
	}
	return c.push(ctx, repos, dir, known)
}

// loadVault stores the values of the case in a config directory of its own and
// reads them back as the commands do.
func (c Case) loadVault(home string) (*privguard.Vault, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	config := "version = 1\n[[vault]]\nname = \"exam\"\ncommand = [\"true\"]\n"
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(config), 0o600); err != nil {
		return nil, err
	}
	store, err := vault.Open(home, "exam")
	if err != nil {
		return nil, err
	}
	var values []vault.Value
	for _, v := range c.Vault {
		values = append(values, vault.Value{Category: "account", Text: string(v)})
	}
	if _, err := store.Add(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), values); err != nil {
		return nil, err
	}
	return privguard.LoadVault(home)
}

func (c Case) text(known privguard.ValueFinder) ([]Hit, error) {
	cfg := privguard.Config{Literals: texts(c.Words), ExtraPatterns: texts(c.Patterns), OwnSecrets: texts(c.Own),
		AllowReasons: c.Reasons, NoMarkers: !c.Private, Vault: known}
	for _, e := range c.Exempt {
		cfg.Fingerprints = append(cfg.Fingerprints, e.Kind+":"+privguard.Fingerprint(string(e.Value)))
	}
	sc, err := privguard.New(cfg)
	if err != nil {
		return nil, err
	}
	input := strings.Join(texts(c.Lines), "\n")
	var t tally
	t.add(false, sc.ScanText("stdin", input)...)
	t.add(true, sc.Advise("stdin", input)...)
	return t.hits, nil
}

// tally counts equal hits.
type tally struct{ hits []Hit }

var (
	shortCommit = regexp.MustCompile(`@[0-9a-f]{8}`)
	fullCommit  = regexp.MustCompile(`commit:[0-9a-f]{40,64}`)
)

// add counts findings; the ids of commits, which a case cannot know, are left
// out of the file names.
func (t *tally) add(warn bool, findings ...privguard.Finding) {
	for _, f := range findings {
		file := fullCommit.ReplaceAllString(shortCommit.ReplaceAllString(f.File, ""), "commit")
		t.count(Hit{Rule: f.Rule, Kind: f.Kind, File: file, Line: f.Line, Count: 1, Warn: warn})
	}
}

func (t *tally) count(h Hit) {
	for i := range t.hits {
		if same := t.hits[i]; same.Rule == h.Rule && same.Kind == h.Kind && same.File == h.File && same.Line == h.Line && same.Warn == h.Warn {
			t.hits[i].Count += h.Count
			return
		}
	}
	t.hits = append(t.hits, h)
}
