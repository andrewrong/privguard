package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/configkeys"
	"github.com/andrewrong/privguard/internal/memo"
	"github.com/andrewrong/privguard/internal/newer"
	"github.com/andrewrong/privguard/internal/vault"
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
	Version int            `toml:"version"`
	Repos   []repoConfig   `toml:"repo"`
	Vaults  []vault.Source `toml:"vault"`
	Review  reviewConfig   `toml:"review"`
	Doctor  doctorConfig   `toml:"doctor"`
}

type repoConfig struct {
	Name       string   `toml:"name"`
	Path       string   `toml:"path"`
	Visibility string   `toml:"visibility"`
	Types      []string `toml:"types"`
	// Review says whether "privguard review" may send content of the repository
	// to the command of [review]; nil is no answer.
	Review *bool `toml:"review"`
	// RequireTerms refuses the checks of the repository without a word in its
	// own words list.
	RequireTerms bool `toml:"require_terms"`
	Approved     []struct {
		Path   string `toml:"path"`
		SHA256 string `toml:"sha256"`
	} `toml:"approved_image"`
}

// check reports the first value of the entry that could never do what it says.
// The error names the key and never the value.
func (r repoConfig) check() error {
	// "~/" is not expanded, so such a path matches no repository; it stays
	// accepted all the same.
	if !filepath.IsAbs(r.Path) && !strings.HasPrefix(r.Path, "~/") {
		return errors.New("repo.path is not an absolute path")
	}
	// Case ignored: some file systems hold both names for one file.
	if r.RequireTerms && strings.EqualFold(r.Name, "global") {
		return errors.New("repo.require_terms cannot be used with the name \"global\": " +
			"its words list would be words/global.txt, the global one; change repo.name")
	}
	for i, a := range r.Approved {
		switch {
		case a.Path == "":
			return fmt.Errorf("repo.approved_image.path of entry %d is missing or empty", i+1)
		case !sha256Hex.MatchString(a.SHA256):
			return fmt.Errorf("repo.approved_image.sha256 of entry %d is not 64 lower-case hexadecimal digits", i+1)
		}
	}
	for i, t := range r.Types {
		if !fileType(t) {
			return fmt.Errorf("entry %d of repo.types is neither a file type such as \".csv\" nor a file name", i+1)
		}
	}
	return nil
}

// fileType reports whether t can be the extension or the whole name of a file.
// A pattern is taken for neither: "types" holds none.
func fileType(t string) bool {
	return t != "" && t != "." && t != ".." && t == strings.TrimSpace(t) &&
		!strings.ContainsAny(t, `/\*?`) && !strings.ContainsFunc(t, unicode.IsControl)
}

// settings are what applies to one repository.
type settings struct {
	repoConfig
	words []string
	// global is how many of words come from the global list; they come first.
	global int
	review reviewConfig
	// sharedName: another [[repo]] has the same name, case ignored.
	sharedName bool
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

var (
	repoName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func loadConfig(home string) (fileConfig, error) {
	var cfg fileConfig
	data, err := newer.ReadTOML(filepath.Join(home, "config.toml"), 1)
	var meta toml.MetaData
	var invalid error // of the decoder, which quotes the file
	if err == nil {
		meta, invalid = toml.Decode(data, &cfg)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return cfg, errors.New("the config directory has no config.toml")
	case errors.Is(err, newer.Err):
		return cfg, fmt.Errorf("config.toml: %w", err)
	case err != nil:
		return cfg, fmt.Errorf("config.toml cannot be read: %s", privguard.Redact(err.Error()))
	case invalid != nil:
		return cfg, fmt.Errorf("config.toml cannot be read: %s", configkeys.Problem(invalid))
	// Before the version: a key in the wrong case is not the key it resembles.
	case len(configkeys.Miscased(meta)) > 0:
		return cfg, unknownKeys(configkeys.Miscased(meta))
	case cfg.Version != 1:
		return cfg, errors.New("config.toml must say version = 1")
	case len(meta.Undecoded()) > 0:
		return cfg, unknownKeys(meta.Undecoded())
	}
	for i, r := range cfg.Repos {
		if !repoName.MatchString(r.Name) || r.Path == "" || (r.Visibility != public && r.Visibility != private) {
			return cfg, fmt.Errorf("config.toml: repo %d needs name (no path separators), path and visibility \"public\" or \"private\"", i+1)
		}
		if err := r.check(); err != nil {
			return cfg, fmt.Errorf("config.toml: repo %d: %w", i+1, err)
		}
	}
	if err := cfg.Review.check(); err != nil {
		return cfg, err
	}
	if err := cfg.Doctor.check(); err != nil {
		return cfg, err
	}
	return cfg, vault.CheckSources(cfg.Vaults)
}

func unknownKeys(keys []toml.Key) error {
	return fmt.Errorf("config.toml has unknown keys: %s", privguard.Redact(fmt.Sprint(keys)))
}

// location is where a repository is: gitDir names it as GIT_DIR does (a
// relative one starts at dir); without gitDir it is the one around dir.
type location struct{ dir, gitDir string }

// commonDirOf is the question commonDir answers. The environment of its git
// differs within a run only by GIT_DIR, which location holds.
type commonDirOf location

// withLocations makes commonDir and entryRepo under the context ask git once
// for a location.
func withLocations(ctx context.Context) context.Context {
	return memo.With[atTopOf](memo.With[commonDirOf](ctx))
}

// commonDir identifies a repository, the same from any of its worktrees.
func commonDir(ctx context.Context, at location) (string, error) {
	return memo.Do(ctx, commonDirOf(at), func() (string, error) { return askCommonDir(ctx, at) })
}

func askCommonDir(ctx context.Context, at location) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--git-common-dir")
	cmd.Dir, cmd.Env = at.dir, privguard.ScrubbedGitEnv()
	if at.gitDir != "" {
		cmd.Env = append(cmd.Env, "GIT_DIR="+at.gitDir)
	}
	out, err := cmd.Output()
	if err != nil {
		return "", errors.New("not a git repository")
	}
	p := strings.TrimSuffix(string(out), "\n")
	if !filepath.IsAbs(p) {
		p = at.dir + string(filepath.Separator) + p // not cleaned: ".." may follow a symbolic link
	}
	return filepath.EvalSymlinks(p)
}

// resolve reads the settings that apply to the repository at. One that no
// [[repo]] names is treated as public. A public repository needs a words list
// with a word in it; a private one may have none (the caller warns), unless its
// [[repo]] says require_terms.
func (a app) resolve(ctx context.Context, home string, at location) (settings, error) {
	var s settings
	if home == "" {
		return s, errors.New("no config directory: pass --home or set " + homeEnv)
	}
	cfg, err := loadConfig(home)
	if err != nil {
		return s, err
	}
	s.review = cfg.Review
	here, hereErr := commonDir(ctx, at)
	found := 0
	for _, r := range cfg.Repos {
		if there, err := entryRepo(ctx, r); hereErr == nil && err == nil && there == here {
			s.repoConfig, found = r, found+1
		}
	}
	named := 0
	for _, r := range cfg.Repos {
		if strings.EqualFold(r.Name, s.Name) {
			named++
		}
	}
	s.sharedName = named > 1
	if found > 1 {
		return s, errors.New("config.toml names this repository more than once")
	}
	if found == 0 {
		var repoHere string
		if hereErr == nil {
			repoHere = here
		}
		if err := a.deadRequired(ctx, cfg.Repos, at, repoHere); err != nil {
			return s, err
		}
	}
	if err := s.requiredTerms(home); err != nil {
		return s, err
	}
	paths := []string{filepath.Join(home, "words", "global.txt")}
	if found == 1 {
		paths = append(paths, filepath.Join(home, "words", s.Name+".txt"))
	}
	for i, p := range paths {
		terms, err := privguard.LoadTerms(p)
		if err != nil {
			return s, err
		}
		if i == 0 {
			s.global = len(terms)
		}
		s.words = append(s.words, terms...)
	}
	if len(s.words) == 0 && s.strict() {
		return s, errors.New("the words lists are missing or empty (words/global.txt in the config directory); a public or unregistered repository needs them")
	}
	return s, nil
}
