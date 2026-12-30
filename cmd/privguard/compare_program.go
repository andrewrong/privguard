package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andrewrong/privguard"
)

// oldScanLimit is how long the scan of the old program may take.
const oldScanLimit = 30 * time.Minute

// The lines of the standard output of scan.
var (
	scanFinding = regexp.MustCompile(`^.+: [a-z0-9._-]+ \[P[1-4]\]$`)
	scanRefused = regexp.MustCompile(`^privguard: refused, (\d+) finding\(s\)\. `)
)

// comparePrograms compares the scan of dir by the program old with that of this
// one, line by line.
func (a app) comparePrograms(ctx context.Context, old, home, dir string) (judgement, error) {
	var out judgement
	// Before either program reads it: git would fetch what is missing, and an
	// older privguard does not keep it from that.
	if err := a.wholeRepository(ctx, dir); err != nil {
		return out, err
	}
	before, err := a.oldScan(ctx, old, home, dir)
	if err != nil {
		return out, fmt.Errorf("the old program: %w", err)
	}
	a.stderr = io.Discard // the reminders of scan are not compared
	found, err := a.scan(ctx, home, dir)
	if err != nil {
		return out, err
	}
	var now []string
	for _, f := range found {
		now = append(now, f.String())
	}
	for _, line := range before {
		if !slices.Contains(now, line) {
			out.weaker = append(out.weaker, weakening{line, ": was refused, now not found"})
		}
	}
	slices.Sort(now)
	for _, line := range slices.Compact(now) {
		if !slices.Contains(before, line) {
			out.stricter++
		}
	}
	return out, nil
}

// noLazyFetch is what keeps git from fetching missing objects.
const noLazyFetch = "GIT_NO_LAZY_FETCH=1"

// wholeRepository reports an error unless the repository dir has every object
// that scan reads. It fetches none.
func (a app) wholeRepository(ctx context.Context, dir string) error {
	cmd := exec.CommandContext(ctx, "git", "rev-list", "--objects", "--missing=print", "--branches", "--tags", "HEAD", "--")
	cmd.Dir, cmd.Env = dir, append(privguard.ScrubbedGitEnv(), noLazyFetch)
	listed, err := cmd.Output()
	if err != nil {
		return errors.New("its objects cannot be listed: no git repository, or objects are missing")
	}
	missing := 0
	for line := range strings.SplitSeq(string(listed), "\n") {
		if strings.HasPrefix(line, "?") {
			missing++
		}
	}
	if missing > 0 {
		return fmt.Errorf("the repository lacks %d object(s), which compare does not fetch", missing)
	}
	return nil
}

// oldScan runs "scan" of the program old, without a shell, and reads the lines
// of its findings.
func (a app) oldScan(ctx context.Context, old, home, dir string) ([]string, error) {
	if strings.ContainsRune(old, filepath.Separator) && !filepath.IsAbs(old) {
		old = filepath.Join(a.dir, old)
	}
	status := 0
	printed, err := a.output(ctx, program{argv: []string{old, "scan", "--home", a.path(home), dir}, dir: a.dir,
		env: append(os.Environ(), noLazyFetch), limit: oldScanLimit, status: &status})
	if err != nil {
		return nil, err
	}
	return readScan(string(printed), status)
}

// readScan reads what scan printed when it ended with status. Anything it does
// not recognise is an error: a line that is lost would read as no change.
func readScan(printed string, status int) ([]string, error) {
	var found []string
	counted := -1
	for i, line := range strings.Split(strings.TrimSuffix(printed, "\n"), "\n") {
		summary := scanRefused.FindStringSubmatch(line)
		switch {
		case printed == "":
		case counted >= 0:
			return nil, errors.New("its output goes on after the summary")
		case summary != nil:
			counted, _ = strconv.Atoi(summary[1])
		case scanFinding.MatchString(line):
			found = append(found, line)
		case strings.HasPrefix(line, "fix: "), strings.HasPrefix(line, "The owner can approve exactly this version "):
		default:
			return nil, fmt.Errorf("line %d of its output is not recognised", i+1)
		}
	}
	clean := status == 0 && printed == ""
	refused := status == 1 && counted > 0 && counted == len(found)
	if !clean && !refused {
		return nil, errors.New("its output does not fit its exit code")
	}
	return found, nil
}
