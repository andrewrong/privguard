package privguard

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/andrewrong/privguard/internal/configkeys"
	"github.com/andrewrong/privguard/internal/newer"
	"github.com/andrewrong/privguard/internal/vault"
)

// realKind is the kind of a real value of the owner found in a text.
const realKind = "real-data"

// ValueFinder finds real values in one line of text. It is used by several
// goroutines at once.
type ValueFinder interface {
	// FindValues returns the byte spans [start,end) of line that hold a real
	// value. They may overlap.
	FindValues(line string) [][2]int
}

// Vault is the ValueFinder of a config directory: it knows the fingerprints
// "privguard vault refresh" stored there, not the values.
type Vault struct {
	set     *vault.Set
	missing []string
	sources []refreshedSource
}

type refreshedSource struct {
	vault.Source
	at time.Time
}

// StaleVault is a vault whose last refresh is longer ago than its
// max_age_days: newer real values are not found.
type StaleVault struct {
	Name      string
	Refreshed time.Time
}

// LoadVault reads the fingerprints of every [[vault]] in config.toml of the
// config directory home. It runs none of their commands. A config without
// [[vault]] gives a Vault that finds nothing; a damaged file is an error. A
// vault without fingerprints is not: see Missing.
func LoadVault(home string) (*Vault, error) {
	sources, err := loadSources(home)
	if err != nil {
		return nil, err
	}
	out := &Vault{}
	var vaults []*vault.Vault
	for _, source := range sources {
		v, err := vault.Open(home, source.Name)
		if err != nil {
			return nil, fmt.Errorf("privguard: vault %q cannot be used: %w", source.Name, err)
		}
		vaults = append(vaults, v)
		if at, ok := v.LastRefresh(); ok {
			out.sources = append(out.sources, refreshedSource{source, at})
		} else {
			out.missing = append(out.missing, source.Name)
		}
	}
	out.set = vault.NewSet(vaults...)
	return out, nil
}

// Missing names the vaults that were never refreshed: their values are not
// found. What is about to become public must not be passed then.
func (v *Vault) Missing() []string { return v.missing }

// Stale names the vaults that are due for a refresh at now.
func (v *Vault) Stale(now time.Time) []StaleVault {
	var out []StaleVault
	for _, s := range v.sources {
		if s.Stale(s.at, now) {
			out = append(out, StaleVault{Name: s.Name, Refreshed: s.at})
		}
	}
	return out
}

// FindValues implements ValueFinder.
func (v *Vault) FindValues(line string) [][2]int { return v.set.Find(line) }

// loadSources reads the [[vault]] tables; the [[repo]] tables, [review] and
// [doctor] are not judged.
func loadSources(home string) ([]vault.Source, error) {
	var cfg struct {
		Version int            `toml:"version"`
		Vaults  []vault.Source `toml:"vault"`
	}
	if home == "" {
		return nil, errors.New("privguard: no config directory")
	}
	data, err := newer.ReadTOML(filepath.Join(home, "config.toml"), 1)
	var meta toml.MetaData
	var invalid error // of the decoder, which quotes the file
	if err == nil {
		meta, invalid = toml.Decode(data, &cfg)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, errors.New("privguard: the config directory has no config.toml")
	case errors.Is(err, newer.Err):
		return nil, fmt.Errorf("privguard: config.toml: %w", err)
	case err != nil:
		return nil, fmt.Errorf("privguard: config.toml cannot be read: %s", Redact(err.Error()))
	case invalid != nil:
		return nil, fmt.Errorf("privguard: config.toml cannot be read: %s", configkeys.Problem(invalid))
	case cfg.Version != 1:
		return nil, errors.New("privguard: config.toml must say version = 1")
	// A misspelt key must not turn the check off.
	case len(configkeys.Miscased(meta)) > 0 || slices.ContainsFunc(meta.Undecoded(), func(k toml.Key) bool {
		return !slices.Contains([]string{"repo", "review", "doctor"}, k[0])
	}):
		return nil, errors.New("privguard: config.toml has unknown keys")
	}
	if err := vault.CheckSources(cfg.Vaults); err != nil {
		return nil, fmt.Errorf("privguard: %w", err)
	}
	return cfg.Vaults, nil
}

// realHits are the real values in line.
func (sc *Scanner) realHits(line string) []hit {
	if sc.vault == nil {
		return nil
	}
	return bothReadings(line, func(read string) []hit {
		var hs []hit
		for _, span := range sc.vault.FindValues(read) {
			hs = append(hs, hit{rule: RuleIdentity, kind: realKind, s: span[0], e: span[1]})
		}
		return hs
	})
}
