package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"

	"github.com/andrewrong/privguard"
)

// probeFinding is what every privguard reports for the probe repository.
const probeFinding = "probe.txt:1: email [P2]"

// probeOldProgram reports why old cannot stand for an earlier privguard. One
// that prints nothing for a repository would pass every comparison, so old must
// first refuse what a repository made for this holds.
func (a app) probeOldProgram(ctx context.Context, old string) error {
	root, err := os.MkdirTemp("", "privguard-probe-")
	if err != nil {
		return errors.New("no temporary directory for the probe of --old-program")
	}
	defer func() { _ = os.RemoveAll(root) }()
	home, repo := filepath.Join(root, "home"), filepath.Join(root, "repo")
	if err := makeProbe(ctx, home, repo); err != nil {
		return fmt.Errorf("the probe of --old-program cannot be made: %w", err)
	}
	found, err := a.oldScan(ctx, old, home, repo)
	if err == nil && !slices.Contains(found, probeFinding) {
		err = errors.New("it does not report what the probe repository holds")
	}
	if err != nil {
		return fmt.Errorf("--old-program is not a usable privguard: %w", err)
	}
	return nil
}

// makeProbe writes a config directory and a repository with one commit, whose
// file holds an address that must be refused.
func makeProbe(ctx context.Context, home, repo string) error {
	for name, body := range map[string]string{
		filepath.Join(home, "config.toml"):         "version = 1\n",
		filepath.Join(home, "words", "global.txt"): "zqprobeword\n",
		// In pieces, so that this file does not hold it.
		filepath.Join(repo, "probe.txt"): "probe@" + "zqprobe.zz\n",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			return err
		}
	}
	const who = "probe@" + "example.com"
	env := append(privguard.ScrubbedGitEnv(), "GIT_AUTHOR_NAME=probe", "GIT_AUTHOR_EMAIL="+who,
		"GIT_COMMITTER_NAME=probe", "GIT_COMMITTER_EMAIL="+who)
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "probe.txt"}, {"commit", "-q", "-m", "probe"}} {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir, cmd.Env = repo, env
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %w", args[0], err)
		}
	}
	return nil
}
