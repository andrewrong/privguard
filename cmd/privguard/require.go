package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/memo"
)

// requiredTerms refuses a repository that says require_terms and has no word in
// its own words list.
func (s settings) requiredTerms(home string) error {
	if !s.RequireTerms {
		return nil
	}
	var why string
	switch privguard.StateOfTerms(filepath.Join(home, "words", s.Name+".txt")) {
	case privguard.TermsFilled:
		return nil
	case privguard.TermsMissing:
		why = "is missing"
	case privguard.TermsEmpty:
		why = "has no word"
	default:
		why = "cannot be read" + whyUnreadable(filepath.Join(home, "words", s.Name+".txt"))
	}
	return fmt.Errorf("[[repo]] %q says require_terms, but its words list words/%s.txt %s", s.Name, s.Name, why)
}

// whyUnreadable is what to add to "cannot be read" about the words list at path.
func whyUnreadable(path string) string {
	if _, err := privguard.LoadTerms(path); errors.Is(err, privguard.ErrTermsNotUTF8) {
		return " (it is not UTF-8)"
	}
	return ""
}

// projectCount is what scan says about the repository's own words list: a
// number, never a word.
func (s settings) projectCount(home string) string {
	switch {
	case s.Name == "":
		return "; no project words list (the repository is not registered)"
	case privguard.StateOfTerms(filepath.Join(home, "words", s.Name+".txt")) == privguard.TermsMissing:
		return fmt.Sprintf("; no project words list (words/%s.txt is missing)", s.Name)
	}
	return fmt.Sprintf(", %d of the project", len(s.words)-s.global)
}

var errNotTop = errors.New("the path is inside a git repository, not at its top")

// entryRepo is the common directory of the repository r names. With
// require_terms the path has to be that repository itself: one that lies inside
// another, as where a repository was moved away, would take the entry to the
// outer one.
func entryRepo(ctx context.Context, r repoConfig) (string, error) {
	common, err := commonDir(ctx, location{dir: r.Path})
	if err != nil || !r.RequireTerms {
		return common, err
	}
	top, err := memo.Do(ctx, atTopOf(r.Path), func() (bool, error) { return askAtTop(ctx, r.Path) })
	if err == nil && !top {
		err = errNotTop
	}
	if err != nil {
		return "", err
	}
	return common, nil
}

// atTopOf is the question askAtTop answers.
type atTopOf string

// askAtTop reports whether dir is the top of a work tree or a bare repository.
// Git starts where symbolic links lead.
func askAtTop(ctx context.Context, dir string) (bool, error) {
	out, err := gitLines(ctx, location{dir: dir},
		"rev-parse", "--is-inside-work-tree", "--is-bare-repository", "--show-prefix", "--git-dir")
	if err != nil {
		return false, err
	}
	// Inside a git directory the prefix is empty too; only at the top of a bare
	// repository is that directory ".".
	return len(out) == 4 && out[2] == "" && (out[0] == "true" || out[1] == "true" && out[3] == "."), nil
}

// deadRequired is for a repository that no [[repo]] names; here is its common
// directory, "" outside of a repository. A [[repo]] with require_terms whose
// path leads to no repository of its own may be this one, moved: it is taken for it when
// it has its name, and refused. Otherwise it is only warned of.
func (a app) deadRequired(ctx context.Context, repos []repoConfig, at location, here string) error {
	var dead []string
	for _, r := range repos {
		if !r.RequireTerms {
			continue
		}
		if _, err := entryRepo(ctx, r); err != nil {
			dead = append(dead, r.Name)
		}
	}
	if len(dead) == 0 {
		return nil
	}
	if here != "" {
		names, err := a.namesOf(ctx, at, here)
		if err != nil {
			return err
		}
		for _, name := range dead {
			if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
				return fmt.Errorf("[[repo]] %q says require_terms, but its repo.path leads to no git repository of its own, "+
					"while this repository has its name; change the repo.path in config.toml", name)
			}
		}
	}
	fmt.Fprintln(a.stderr, "privguard: warning: the repo.path of a [[repo]] with require_terms leads to no git repository of its own")
	return nil
}

// namesOf are what the repository at may be called: the name of its main
// directory and the last part of each address of its remotes, without ".git".
func (a app) namesOf(ctx context.Context, at location, common string) ([]string, error) {
	main := common
	if filepath.Base(main) == ".git" {
		main = filepath.Dir(main)
	}
	names := []string{cutGitSuffix(filepath.Base(main))}
	// A git directory kept apart does not tell where its work tree is. The
	// directory of the run does, when it is in the main one.
	if out, err := gitLines(ctx, location{dir: at.dir}, "rev-parse", "--absolute-git-dir", "--show-toplevel"); err == nil && len(out) == 2 {
		if gitDir, err := filepath.EvalSymlinks(out[0]); err == nil && gitDir == common {
			names = append(names, filepath.Base(out[1]))
		}
	}
	addresses, err := a.remoteAddresses(ctx, at)
	if err != nil {
		return nil, errors.New("the remotes of the repository cannot be read")
	}
	for _, address := range addresses {
		names = append(names, nameIn(address))
	}
	return names, nil
}

// remoteAddresses are the addresses of the remotes, both as they are written
// and as git uses them: insteadOf and pushInsteadOf of the user's
// configuration rewrite them.
func (a app) remoteAddresses(ctx context.Context, at location) ([]string, error) {
	lines, err := gitLines(ctx, at, "config", "--get-regexp", `^remote\..*\.(url|pushurl)$`)
	var exited *exec.ExitError
	switch {
	case errors.As(err, &exited) && exited.ExitCode() == 1: // no remote
		return nil, nil
	case err != nil:
		return nil, err
	}
	var out []string
	fetched := map[string]bool{} // by the remote: whether it has a url
	for _, line := range lines {
		key, address, _ := strings.Cut(line, " ")
		out = append(out, address)
		dot := strings.LastIndex(key, ".")
		remote := strings.TrimPrefix(key[:dot], "remote.")
		fetched[remote] = fetched[remote] || key[dot:] == ".url"
	}
	env := a.userGitEnv()
	if at.gitDir != "" {
		env = append(env, "GIT_DIR="+at.gitDir)
	}
	for _, remote := range slices.Sorted(maps.Keys(fetched)) {
		kinds := [][]string{{"--push"}}
		if fetched[remote] {
			kinds = append(kinds, nil)
		}
		for _, kind := range kinds {
			args := append(append([]string{"remote", "get-url", "--all"}, kind...), "--", remote)
			used, err := linesOfGit(ctx, at.dir, env, args...)
			if err != nil {
				return nil, err
			}
			out = append(out, used...)
		}
	}
	return out, nil
}

// nameIn is what the address of a remote calls the repository: its last part,
// without a closing "/.git" or ".git" in any case.
func nameIn(address string) string {
	trimmed := strings.TrimRight(cutGitSuffix(strings.TrimRight(address, "/")), "/")
	// "host:name" has no slash before the name.
	last := path.Base(trimmed)
	return last[strings.LastIndex(last, ":")+1:]
}

// cutGitSuffix is s without a closing ".git", whatever its case.
func cutGitSuffix(s string) string {
	if n := len(s) - len(".git"); n >= 0 && strings.EqualFold(s[n:], ".git") {
		return s[:n]
	}
	return s
}

// gitLines are the lines a git command prints about the repository at.
func gitLines(ctx context.Context, at location, args ...string) ([]string, error) {
	env := privguard.ScrubbedGitEnv()
	if at.gitDir != "" {
		env = append(env, "GIT_DIR="+at.gitDir)
	}
	return linesOfGit(ctx, at.dir, env, args...)
}

// linesOfGit are the lines a git command started in dir with env prints.
func linesOfGit(ctx context.Context, dir string, env []string, args ...string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env = dir, env
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"), nil
}
