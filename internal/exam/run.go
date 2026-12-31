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
	template := filepath.Join(root, "template")
	if err := makeTemplate(ctx, template); err != nil {
		return report, err
	}
	for i, c := range s.Cases {
		dir := filepath.Join(root, fmt.Sprint(i))
		known, err := c.known(dir + "-home")
		if err != nil {
			return report, fmt.Errorf("exam %s: %s", c.ID, privguard.Redact(err.Error()))
		}
		got, err := c.hits(ctx, template, dir, known)
		if err != nil {
			return report, fmt.Errorf("exam %s: %s", c.ID, privguard.Redact(err.Error()))
		}
		report.Problems = append(report.Problems, c.differences(got)...)
		redaction, err := c.redaction(known)
		if err != nil {
			return report, fmt.Errorf("exam %s: %s", c.ID, privguard.Redact(err.Error()))
		}
		report.Problems = append(report.Problems, redaction...)
	}
	// What was cut short may have looked like a difference.
	if err := ctx.Err(); err != nil {
		return report, err
	}
	gl, err := gitleaks.Load()
	if err != nil {
		return report, err
	}
	report.Problems = append(report.Problems, s.Pin.differences(gl.AllIDs())...)
	report.Problems = append(report.Problems, s.Names.differences()...)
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

// known is the fingerprint store of the case, kept in home; nil when the case
// has no values.
func (c Case) known(home string) (privguard.ValueFinder, error) {
	if len(c.Vault) == 0 {
		return nil, nil
	}
	v, err := c.loadVault(home)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// hits takes one case in the directory dir, which it may create.
func (c Case) hits(ctx context.Context, template, dir string, known privguard.ValueFinder) ([]Hit, error) {
	switch c.Op {
	case opText:
		return c.text(known)
	case opScan:
		return c.scan(ctx, template, dir, known)
	}
	return c.push(ctx, template, dir, known)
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

// scanner is the scanner of a text case.
func (c Case) scanner(known privguard.ValueFinder) (*privguard.Scanner, error) {
	cfg := privguard.Config{Literals: texts(c.Words), ExtraPatterns: texts(c.Patterns), OwnSecrets: texts(c.Own),
		AllowReasons: c.Reasons, NoMarkers: !c.Private, Vault: known}
	for _, e := range c.Exempt {
		cfg.Fingerprints = append(cfg.Fingerprints, e.Kind+":"+privguard.Fingerprint(string(e.Value)))
	}
	return privguard.New(cfg)
}

// input is what a text case is asked about.
func (c Case) input() string { return strings.Join(texts(c.Lines), "\n") }

func (c Case) text(known privguard.ValueFinder) ([]Hit, error) {
	sc, err := c.scanner(known)
	if err != nil {
		return nil, err
	}
	input := c.input()
	var t tally
	switch {
	case c.TagObject:
		t.add(false, sc.CheckTagObject([]byte(input))...)
	case c.Asset != "":
		t.add(false, sc.Scan(c.Asset, File{Lines: c.Lines, Binary: true}.content())...)
	case c.File != "":
		t.add(false, sc.Scan(c.File, []byte(input))...)
	default:
		t.add(false, sc.ScanText("stdin", input)...)
		t.add(true, sc.Advise("stdin", input)...)
	}
	return t.hits, nil
}

// redaction says whether Redact makes of the lines what the case expects. The
// line names the case only: what is left in the text may be what it hides.
func (c Case) redaction(known privguard.ValueFinder) ([]string, error) {
	if len(c.Redacted) == 0 {
		return nil, nil
	}
	sc, err := c.scanner(known)
	if err != nil {
		return nil, err
	}
	if sc.Redact(c.input()) == strings.Join(texts(c.Redacted), "\n") {
		return nil, nil
	}
	return []string{fmt.Sprintf("exam %s: the redacted text differs", c.ID)}, nil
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
