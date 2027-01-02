package coverage

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"slices"
)

// The exit codes of the evaluation.
const (
	exitClean  = 0 // known misses included
	exitMissed = 1 // a case recorded as blocked or masked is missed
	exitCannot = 2 // a case cannot be read or did not run
)

// Main takes the cases of fsys, prints the report to stdout and returns the
// exit status.
func Main(ctx context.Context, fsys fs.FS, checks Checks, stdout, stderr io.Writer) int {
	cat := DefaultCatalog()
	set, err := Load(fsys, cat)
	if err != nil {
		fmt.Fprintln(stderr, "coverage:", err)
		return exitCannot
	}
	results, err := set.Run(ctx, checks)
	if err == nil {
		err = Write(stdout, cat, results)
	}
	if err != nil {
		fmt.Fprintln(stderr, "coverage:", set.scrub(err.Error()))
		return exitCannot
	}
	return results.exitCode()
}

// exitCode is the worst of what happened to the cases.
func (r Results) exitCode() int {
	code := exitClean
	if slices.ContainsFunc(r.Samples, func(s Sampled) bool { return s.Err != "" }) {
		return exitCannot
	}
	for _, i := range r.Items {
		switch i.standing() {
		case notRun:
			return exitCannot
		case failed:
			code = exitMissed
		}
	}
	return code
}
