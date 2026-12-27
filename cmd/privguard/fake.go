package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	"github.com/andrewrong/privguard/internal/fake"
)

// errUsage is a command line fake does not accept.
var errUsage = errors.New("usage")

// fake writes the fake of one JSON document to standard output. Nothing is
// written there unless the whole result is good.
func (a app) fake(args []string) int {
	file, opt, err := fakeArgs(args)
	if err != nil {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	out, err := a.fakeFile(file, opt)
	var refused *fake.Refusal
	if errors.As(err, &refused) {
		fmt.Fprintf(a.stderr, "%v\nprivguard fake: refused, no output. Rename or remove what is named above, or release it with --keep.\n", refused)
		return exitFinding
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard fake: no output: %v\n", err)
		return exitError
	}
	if _, err := a.stdout.Write(out); err != nil {
		fmt.Fprintf(a.stderr, "privguard fake: write the result: %v\n", err)
		return exitError
	}
	return exitClean
}

func (a app) fakeFile(file string, opt fake.Options) ([]byte, error) {
	input, err := a.readInput(file)
	if err != nil {
		return nil, err
	}
	return fake.JSON(input, opt)
}

// fakeArgs reads the flags before and after the one file argument.
func fakeArgs(args []string) (file string, opt fake.Options, err error) {
	flags := flag.NewFlagSet("fake", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	seeded := false
	flags.Func("seed", "seed of the fake values", func(s string) error {
		n, err := strconv.ParseInt(s, 10, 64)
		opt.Seed, seeded = n, true
		return err
	})
	flags.Func("keep", "name of a field to leave as it is", func(s string) error {
		opt.Keep = append(opt.Keep, s)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return "", opt, errUsage
	}
	if flags.NArg() == 0 {
		return "", opt, errUsage
	}
	file = flags.Arg(0)
	if err := flags.Parse(flags.Args()[1:]); err != nil || flags.NArg() > 0 || !seeded {
		return "", opt, errUsage
	}
	return file, opt, nil
}

// readInput reads a file, or standard input for "-".
func (a app) readInput(file string) ([]byte, error) {
	if file == "-" {
		return readBounded(a.stdin)
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(a.dir, file)
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("open the file: %w", withoutPath(err))
	}
	defer f.Close()
	return readBounded(f)
}

func readBounded(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxText+1))
	if err != nil {
		return nil, fmt.Errorf("read the input: %w", withoutPath(err))
	}
	if len(data) > maxText {
		return nil, fmt.Errorf("input is over %d bytes", maxText)
	}
	return data, nil
}

// withoutPath drops the file name an error of the os package carries.
func withoutPath(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}
