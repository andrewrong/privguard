package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/andrewrong/privguard/internal/review"
)

// dismiss runs "review dismiss": the owner has dealt with these findings.
func (a app) dismiss(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("review dismiss", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home := flags.String("home", "", "config directory")
	if flags.Parse(args) != nil || flags.NArg() == 0 {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	if err := a.runDismiss(ctx, *home, flags.Args()); err != nil {
		fmt.Fprintf(a.stderr, "privguard review dismiss: not done: %v\n", err)
		return exitError
	}
	for _, id := range flags.Args() {
		fmt.Fprintf(a.stdout, "privguard review: dismissed [%s]\n", id)
	}
	return exitClean
}

func (a app) runDismiss(ctx context.Context, home string, ids []string) error {
	s, err := a.resolve(ctx, home, location{dir: a.dir})
	if err != nil {
		return err
	}
	if err := s.namesState(); err != nil {
		return err
	}
	return review.Dismiss(home, s.Name, ids)
}
