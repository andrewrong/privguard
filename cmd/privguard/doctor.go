package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
)

// doctorConfig is the table [doctor] of config.toml.
type doctorConfig struct {
	Roots   []string `toml:"roots"`   // the directories to look for repositories in
	Exclude []string `toml:"exclude"` // directories that are not entered
}

// check reports what makes the table unusable. Missing roots are not judged
// here: only doctor needs them.
func (c doctorConfig) check() error {
	for _, list := range []struct {
		key   string
		paths []string
	}{{"roots", c.Roots}, {"exclude", c.Exclude}} {
		for i, p := range list.paths {
			if !filepath.IsAbs(p) {
				return fmt.Errorf("config.toml: entry %d of %s in [doctor] is not an absolute path", i+1, list.key)
			}
		}
	}
	return nil
}

// doctor reports which repositories of this machine have their pushes checked.
// It changes nothing.
func (a app) doctor(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home := flags.String("home", "", "config directory")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	r, err := a.examine(ctx, *home)
	if r != nil {
		r.print(a.stdout)
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard doctor: not checked: %v\n", err)
		return exitError
	}
	return r.code()
}

// examination is what one run of doctor knows before it looks at a repository.
type examination struct {
	app
	home       string
	registered map[string][]repoConfig // by the common directory
}

// Without roots it looks for no repository: what it can tell without them comes
// with the error.
func (a app) examine(ctx context.Context, home string) (*diagnosis, error) {
	if home == "" {
		return nil, errors.New("no config directory: pass --home or set " + homeEnv)
	}
	home = a.abs(home)
	cfg, err := loadConfig(home)
	if err != nil {
		return nil, err
	}
	e := examination{app: a, home: home, registered: map[string][]repoConfig{}}
	absent := map[string]bool{} // by the path
	for _, r := range cfg.Repos {
		if common, err := commonDir(ctx, location{dir: r.Path}); err == nil {
			e.registered[common] = append(e.registered[common], r)
		} else {
			absent[r.Path] = true
		}
	}
	vaults, usable := e.vaults(cfg.Vaults)
	mask, err := e.masker(cfg.Repos, usable)
	if err != nil {
		return nil, err
	}
	out := &diagnosis{mask: mask}
	if len(cfg.Doctor.Roots) == 0 {
		out.sections = append(out.sections, e.global(ctx))
		vaults = section{title: vaults.title} // only the entries are looked at
		e.registrations(&vaults, cfg.Repos, absent, mask)
		if len(vaults.remarks) > 0 {
			out.sections = append(out.sections, vaults)
		}
		return out, errors.New("config.toml names no roots in [doctor]: the directories to look for repositories in")
	}
	found := find(cfg.Doctor)
	out.excluded, out.skipped = found.countExcluded, found.countSkipped
	repos := repositories(ctx, found.places)
	for _, r := range repos {
		out.sections = append(out.sections, e.repository(ctx, r))
	}
	e.github(ctx, repos, out.sections)
	if len(repos) == 0 {
		out.sections = append(out.sections, e.global(ctx))
	}
	out.sections = append(out.sections, found.unread...)
	e.registrations(&vaults, cfg.Repos, absent, mask)
	if len(vaults.remarks) > 0 {
		out.sections = append(out.sections, vaults)
	}
	return out, nil
}
