package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/andrewrong/privguard/internal/exam"
)

// selftest takes the exam built into the program. It reads no config, uses no
// network and calls no model. An interrupt or a termination ends the run, which
// still removes what it wrote.
func (a app) selftest(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("selftest", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	unsampled := flags.Bool("unsampled", false, "list the gitleaks rules without a sample")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	files := a.exams
	if files == nil {
		files = exam.Files()
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	set, err := exam.Load(files)
	var report exam.Report
	if err == nil {
		report, err = set.Run(ctx)
	}
	if ctx.Err() != nil {
		err = errors.New("interrupted") // what failed then failed for that
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard selftest: not run: %v\n", err)
		return exitError
	}
	if len(report.Problems) > 0 {
		for _, p := range report.Problems {
			fmt.Fprintln(a.stdout, p)
		}
		fmt.Fprintf(a.stdout, "privguard selftest: failed, %d difference(s) from the exam\n", len(report.Problems))
		return exitFinding
	}
	fmt.Fprintf(a.stdout, "selftest: %d exams passed; gitleaks rules: %d with a sample, %d without\n",
		report.Exams, len(report.Sampled), len(report.Unsampled))
	if *unsampled {
		for _, id := range report.Unsampled {
			if slices.Contains(set.Pin.NeverHits, id) {
				id += " (has no expression and never hits)"
			}
			fmt.Fprintln(a.stdout, id)
		}
	}
	return exitClean
}
