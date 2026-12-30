package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andrewrong/privguard"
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
		why = "cannot be read"
	}
	return fmt.Errorf("[[repo]] %q says require_terms, but its words list words/%s.txt %s", s.Name, s.Name, why)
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

// deadRequired is for a repository that no [[repo]] names; here is its common
// directory, "" outside of a repository. A [[repo]] with require_terms whose
// path leads to no repository may be this one, moved: it is taken for it when
// it has its name, and refused. Otherwise it is only warned of.
func (a app) deadRequired(ctx context.Context, repos []repoConfig, at location, here string) error {
	var dead []string
	for _, r := range repos {
		if !r.RequireTerms {
			continue
		}
		if _, err := commonDir(ctx, location{dir: r.Path}); err != nil {
			dead = append(dead, r.Name)
		}
	}
	if len(dead) == 0 {
		return nil
	}
	if here != "" {
		names, err := namesOf(ctx, at, here)
		if err != nil {
			return err
		}
		for _, name := range dead {
			if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
				return fmt.Errorf("[[repo]] %q says require_terms, but its repo.path leads to no git repository, "+
					"while this repository has its name; change the repo.path in config.toml", name)
			}
		}
	}
	fmt.Fprintln(a.stderr, "privguard: warning: the repo.path of a [[repo]] with require_terms leads to no git repository")
	return nil
}

// namesOf are what the repository at may be called: the name of its main
// directory and the last part of each address of its remotes, without ".git".
func namesOf(ctx context.Context, at location, common string) ([]string, error) {
	main := common
	if filepath.Base(main) == ".git" {
		main = filepath.Dir(main)
	}
	names := []string{strings.TrimSuffix(filepath.Base(main), ".git")}
	// A git directory kept apart does not tell where its work tree is. The
	// directory of the run does, when it is in the main one.
	if out, err := gitLines(ctx, location{dir: at.dir}, "rev-parse", "--absolute-git-dir", "--show-toplevel"); err == nil && len(out) == 2 {
		if gitDir, err := filepath.EvalSymlinks(out[0]); err == nil && gitDir == common {
			names = append(names, filepath.Base(out[1]))
		}
	}
	remotes, err := gitLines(ctx, at, "config", "--get-regexp", `^remote\..*\.(url|pushurl)$`)
	var exited *exec.ExitError
	switch {
	case errors.As(err, &exited) && exited.ExitCode() == 1: // none
	case err != nil:
		return nil, errors.New("the remotes of the repository cannot be read")
	}
	for _, line := range remotes {
		_, url, _ := strings.Cut(line, " ")
		// "host:name" has no slash before the name.
		last := path.Base(strings.TrimRight(url, "/"))
		last = last[strings.LastIndex(last, ":")+1:]
		names = append(names, strings.TrimSuffix(last, ".git"))
	}
	return names, nil
}

// gitLines are the lines a git command prints about the repository at.
func gitLines(ctx context.Context, at location, args ...string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env = at.dir, privguard.ScrubbedGitEnv()
	if at.gitDir != "" {
		cmd.Env = append(cmd.Env, "GIT_DIR="+at.gitDir)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"), nil
}
