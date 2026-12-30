package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andrewrong/privguard/internal/review"
)

// The exit codes of review; doctor has the second one too.
const (
	exitModel      = 3 // the model gave no usable answer
	exitUnfinished = 4 // not everything was read or found out
)

// review runs "review": it gives the new committed content of a repository to
// the command of [review].
func (a app) review(ctx context.Context, args []string) int {
	if len(args) > 0 && args[0] == "dismiss" {
		return a.dismiss(ctx, args[1:])
	}
	flags := flag.NewFlagSet("review", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home := flags.String("home", "", "config directory")
	full := flags.Bool("full", false, "start over with the whole tree")
	if flags.Parse(args) != nil || flags.NArg() > 1 {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	dir := flags.Arg(0)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(a.dir, dir)
	}
	res, err := a.runReview(ctx, *home, dir, *full)
	a.reportReview(res)
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard review: not done: %v\n", err)
		return exitError
	}
	switch {
	case res.Failure != nil:
		fmt.Fprintf(a.stderr, "privguard review: the model gave no usable answer: %v\n", res.Failure)
		return exitModel
	case len(res.Open) > 0:
		return exitFinding
	case !res.Finished():
		return exitUnfinished
	}
	return exitClean
}

// reportReview prints the places and privguard's own reasons, never a line of
// the repository or a word of the model.
func (a app) reportReview(res review.Result) {
	for _, f := range res.Open {
		fmt.Fprintln(a.stdout, f)
	}
	for _, f := range res.Gone {
		fmt.Fprintf(a.stdout, "%s: no longer at HEAD; the history still holds it [%s]\n", f.Place(), f.ID)
	}
	if res.BlocksLeft > 0 {
		later := ""
		if res.LaterCommits {
			later = " and later commits"
		}
		fmt.Fprintf(a.stdout, "privguard review: not finished: %d block(s)%s left; run it again to go on\n", res.BlocksLeft, later)
	}
	for _, name := range res.TooLarge {
		fmt.Fprintf(a.stdout, "privguard review: not finished: %s is too large to read; look at it yourself\n", name)
	}
	for _, at := range res.Unread {
		fmt.Fprintf(a.stdout, "privguard review: not finished: %s is too long for one call; look at it yourself\n", at)
	}
	for _, u := range res.Unreviewed {
		fmt.Fprintf(a.stdout, "privguard review: not reviewed: %s\n", u)
	}
	if res.Binary > 0 {
		fmt.Fprintf(a.stdout, "privguard review: %d binary file(s) not read\n", res.Binary)
	}
	if len(res.Open) > 0 {
		fmt.Fprintf(a.stdout, "privguard review: %d suspicious line(s), named by a model that may be wrong. No push is stopped. "+
			"Look at each; a private value has to leave every commit that holds it.\n", len(res.Open))
	}
}

func (a app) runReview(ctx context.Context, home, dir string, full bool) (review.Result, error) {
	s, err := a.resolve(ctx, home, location{dir: dir})
	if err != nil {
		return review.Result{}, err
	}
	if err := s.mayReview(); err != nil {
		return review.Result{}, err
	}
	a.warnNoWords(s)
	// Strict whatever the visibility: without its fingerprints the real values
	// of a vault would be sent.
	known, err := a.loadVault(home, true)
	if err != nil {
		return review.Result{}, err
	}
	return review.Run(ctx, review.Options{
		Home: home, Name: s.Name, Dir: dir, Full: full, Terms: s.words, Vault: known,
		ContextLines: s.review.contextLines(), MaxPromptBytes: s.review.maxPromptBytes(), MaxCalls: s.review.maxCalls(),
		Ask: func(ctx context.Context, prompt string) ([]byte, error) {
			return a.askModel(ctx, s.review, prompt)
		},
	})
}

// askModel runs the command of c with prompt on its standard input, in an empty
// directory, so that it does not start inside the repository.
func (a app) askModel(ctx context.Context, c reviewConfig, prompt string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "privguard-review-")
	if err != nil {
		return nil, fmt.Errorf("%w: no temporary directory can be made", review.ErrCannotStart)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	env := slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return name == homeEnv || name == "PWD" || name == "OLDPWD"
	})
	return a.output(ctx, program{argv: c.Command, dir: dir, limit: c.timeout(),
		env: append(env, "PWD="+dir), stdin: strings.NewReader(prompt)})
}
