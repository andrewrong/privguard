package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/andrewrong/privguard"
)

// The config directory (--home or PRIVGUARD_HOME) holds config.toml, the
// private words lists words/global.txt and words/<name>.txt, and the
// fingerprints under vault/.

const (
	homeEnv = "PRIVGUARD_HOME"
	public  = "public"
	private = "private"
)

type fileConfig struct {
	Version int           `toml:"version"`
	Repos   []repoConfig  `toml:"repo"`
	Vaults  []vaultConfig `toml:"vault"`
}

// vaultConfig is one source of real values: a command that prints them.
type vaultConfig struct {
	Name    string   `toml:"name"`
	Command []string `toml:"command"` // the program and its arguments, no shell
	Timeout *int64   `toml:"timeout_seconds"`
	MaxAge  *int64   `toml:"max_age_days"`
}

type repoConfig struct {
	Name       string   `toml:"name"`
	Path       string   `toml:"path"`
	Visibility string   `toml:"visibility"`
	Types      []string `toml:"types"`
	Approved   []struct {
		Path   string `toml:"path"`
		SHA256 string `toml:"sha256"`
	} `toml:"approved_image"`
}

// settings are what applies to one repository.
type settings struct {
	repoConfig
	words []string
}

// strict: anything not declared private is judged as public.
func (s settings) strict() bool { return s.Visibility != private }

func (s settings) approved() []privguard.ApprovedImage {
	var out []privguard.ApprovedImage
	for _, a := range s.Approved {
		out = append(out, privguard.ApprovedImage{Path: a.Path, SHA256: a.SHA256})
	}
	return out
}

var repoName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

func loadConfig(home string) (fileConfig, error) {
	var cfg fileConfig
	meta, err := toml.DecodeFile(filepath.Join(home, "config.toml"), &cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return cfg, errors.New("the config directory has no config.toml")
	case err != nil:
		return cfg, fmt.Errorf("config.toml cannot be read: %s", privguard.Redact(err.Error()))
	case cfg.Version != 1:
		return cfg, errors.New("config.toml must say version = 1")
	case len(meta.Undecoded()) > 0:
		return cfg, fmt.Errorf("config.toml has unknown keys: %s", privguard.Redact(fmt.Sprint(meta.Undecoded())))
	}
	for i, r := range cfg.Repos {
		if !repoName.MatchString(r.Name) || r.Path == "" || (r.Visibility != public && r.Visibility != private) {
			return cfg, fmt.Errorf("config.toml: repo %d needs name (no path separators), path and visibility \"public\" or \"private\"", i+1)
		}
	}
	return cfg, checkVaults(cfg.Vaults)
}

// maxTimeout is the longest timeout_seconds a time.Duration holds.
const maxTimeout = int64(math.MaxInt64 / time.Second)

func checkVaults(vaults []vaultConfig) error {
	for i, v := range vaults {
		var wrong string
		switch {
		case !repoName.MatchString(v.Name):
			wrong = "needs a name (no path separators)"
		// Case is ignored: some file systems give both names one file.
		case slices.ContainsFunc(vaults[:i], func(o vaultConfig) bool { return strings.EqualFold(o.Name, v.Name) }):
			wrong = "has a name that is there twice"
		case len(v.Command) == 0 || v.Command[0] == "":
			wrong = "needs a command: the program and its arguments"
		case v.Timeout != nil && (*v.Timeout <= 0 || *v.Timeout > maxTimeout):
			wrong = "has a timeout_seconds that is not a usable positive number"
		case v.MaxAge != nil && *v.MaxAge <= 0:
			wrong = "has a max_age_days that is not positive"
		default:
			continue
		}
		return fmt.Errorf("config.toml: vault %d %s", i+1, wrong)
	}
	return nil
}

// commonDir identifies a repository, the same from any of its worktrees.
func commonDir(ctx context.Context, dir string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--git-common-dir")
	cmd.Dir, cmd.Env = dir, privguard.ScrubbedGitEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", errors.New("not a git repository")
	}
	p := strings.TrimSuffix(string(out), "\n")
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.EvalSymlinks(p)
}

// resolve reads the settings that apply to the repository at dir. A directory
// no [[repo]] names is treated as public. A public repository needs a words
// list with a word in it; a private one may have none (the caller warns).
func resolve(ctx context.Context, home, dir string) (settings, error) {
	var s settings
	if home == "" {
		return s, errors.New("no config directory: pass --home or set " + homeEnv)
	}
	cfg, err := loadConfig(home)
	if err != nil {
		return s, err
	}
	here, hereErr := commonDir(ctx, dir)
	found := 0
	for _, r := range cfg.Repos {
		if there, err := commonDir(ctx, r.Path); hereErr == nil && err == nil && there == here {
			s.repoConfig, found = r, found+1
		}
	}
	if found > 1 {
		return s, errors.New("config.toml names this repository more than once")
	}
	paths := []string{filepath.Join(home, "words", "global.txt")}
	if found == 1 {
		paths = append(paths, filepath.Join(home, "words", s.Name+".txt"))
	}
	if s.words, err = privguard.LoadTermsAll(paths...); err != nil {
		return s, err
	}
	if len(s.words) == 0 && s.strict() {
		return s, errors.New("the words lists are missing or empty (words/global.txt in the config directory); a public or unregistered repository needs them")
	}
	return s, nil
}
