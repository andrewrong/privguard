package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/andrewrong/privguard/fake"
	"github.com/andrewrong/privguard/internal/homefile"
	"github.com/andrewrong/privguard/internal/manifest"
	"github.com/andrewrong/privguard/internal/newer"
)

// errUsage is a command line fake does not accept.
var errUsage = errors.New("usage")

// textNotice goes with every faked text.
const textNotice = "privguard fake: only values with a known shape were replaced (dates, addresses, numbers and the like). " +
	"It does not recognise names of persons, companies or projects, nor other words: put them in a words list (--home) or read the output. " +
	"This run does not make the text fit to be published."

// fakeRequest is the command line of one run of fake.
type fakeRequest struct {
	check []string // the data files of --check; nil: a document is faked
	file  string
	out   *string // the data file of --out; nil: standard output
	text  bool    // the input is plain text
	home  string  // the config directory for a text; empty: none
	opt   fake.Options
}

// fake writes the fake of one JSON or JSONL document, or of a plain text, to
// standard output, or of a document with --out to a data file and its manifest. Nothing is written unless the whole result
// is good.
func (a app) fake(ctx context.Context, args []string) int {
	req, err := fakeArgs(args)
	if err != nil {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if req.check != nil {
		return a.fakeCheck(req.check)
	}
	advice := "Rename or remove what is named above, or release it with --keep."
	switch {
	case req.text:
		advice = "Remove or rewrite what is named above in the input."
		err = a.fakeText(ctx, req)
	case req.out != nil:
		err = a.fakeToFile(req)
	default:
		err = a.fakeToStdout(req)
	}
	var refused *fake.Refusal
	if errors.As(err, &refused) {
		fmt.Fprintf(a.stderr, "%v\nprivguard fake: refused, no output. %s\n", refused, advice)
		return exitFinding
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard fake: no output: %v\n", err)
		return exitError
	}
	return exitClean
}

// fakeCheck says which of the data files do not match their manifest.
func (a app) fakeCheck(files []string) int {
	code := exitClean
	for _, name := range files {
		metaName, _ := manifest.Name(name) // fakeArgs took no other name
		err := a.verifyPair(name, metaName)
		if err == nil {
			continue
		}
		fmt.Fprintf(a.stderr, "%s: %v\n", name, err)
		switch {
		case !mismatch(err):
			code = exitError
		case code == exitClean:
			code = exitFinding
		}
	}
	return code
}

// mismatch tells a pair that does not match from one that cannot be read.
func mismatch(err error) bool {
	return errors.Is(err, errNoData) || errors.Is(err, errNoManifest) ||
		errors.Is(err, manifest.ErrUnreadable) || errors.Is(err, manifest.ErrChanged) ||
		errors.Is(err, manifest.ErrShared) || errors.Is(err, newer.Err)
}

func (a app) fakeToStdout(req fakeRequest) error {
	input, err := a.readInput(req.file)
	if err != nil {
		return err
	}
	out, err := fake.JSON(input, req.opt)
	if err != nil {
		return err
	}
	return a.writeResult(out)
}

// fakeText writes the fake of a plain text to standard output. The words lists
// and vaults of a config directory judge the result too, if there is one.
func (a app) fakeText(ctx context.Context, req fakeRequest) error {
	home := req.home
	if home == "" {
		home = a.getenv(homeEnv)
	}
	if home != "" {
		rules, err := a.textScanner(ctx, home)
		if err != nil {
			return err
		}
		req.opt.Scanner = rules
	}
	input, err := a.readInput(req.file)
	if err != nil {
		return err
	}
	out, err := fake.Text(input, req.opt)
	if err != nil {
		return err
	}
	if err := a.writeResult(out); err != nil {
		return err
	}
	fmt.Fprintln(a.stderr, textNotice)
	return nil
}

func (a app) writeResult(out []byte) error {
	if _, err := a.stdout.Write(out); err != nil {
		return fmt.Errorf("write the result: %w", err)
	}
	return nil
}

func (a app) fakeToFile(req fakeRequest) error {
	end := ".fake.json"
	if req.opt.JSONL {
		end = ".fake.jsonl"
	}
	metaName, ok := manifest.Name(*req.out)
	if !ok || !strings.HasSuffix(*req.out, end) {
		return fmt.Errorf("--out must name a file <name>%s", end)
	}
	input, err := a.readInput(req.file)
	if err != nil {
		return err
	}
	data, meta, err := fake.WithManifest(input, req.opt)
	if err != nil {
		return err
	}
	if err := a.replaceable(*req.out, metaName); err != nil {
		return err
	}
	for _, f := range []struct {
		name    string
		content []byte
	}{{*req.out, data}, {metaName, meta}} {
		if err := homefile.ReplaceMode(a.abs(f.name), f.content, 0o644); err != nil {
			return fmt.Errorf("write the file: %w", err)
		}
	}
	return nil
}

// replaceable allows --out to write: neither file is there, or both are and
// match each other. Anything else may be someone's own file.
func (a app) replaceable(dataName, metaName string) error {
	if other := manifest.Other(dataName); a.exists(other) {
		return fmt.Errorf("%s is there: %w", other, manifest.ErrShared)
	}
	there := 0
	for _, name := range []string{dataName, metaName} {
		info, err := os.Lstat(a.abs(name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("look at %s: %w", name, withoutPath(err))
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is there and is no regular file", name)
		}
		there++
	}
	if there == 0 {
		return nil
	}
	if err := a.verifyPair(dataName, metaName); err != nil {
		return fmt.Errorf("%s is there and is not overwritten: %w; move it and its manifest away first", dataName, err)
	}
	return nil
}

// The files of a pair that can be missing.
var (
	errNoData     = errors.New("the data file is missing")
	errNoManifest = errors.New("the manifest is missing")
)

// verifyPair reads a data file and its manifest: nil when they match.
func (a app) verifyPair(dataName, metaName string) error {
	data, err := a.readPart(dataName, errNoData)
	if err != nil {
		return err
	}
	if a.exists(manifest.Other(dataName)) {
		return manifest.ErrShared
	}
	meta, err := a.readPart(metaName, errNoManifest)
	if err != nil {
		return err
	}
	return manifest.Verify(data, meta)
}

// exists tells whether anything has the name.
func (a app) exists(name string) bool {
	_, err := os.Lstat(a.abs(name))
	return err == nil
}

// readPart reads one file of a pair; missing is the error when it is not there.
func (a app) readPart(name string, missing error) ([]byte, error) {
	data, err := a.readInput(a.abs(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, missing
	}
	return data, err
}

// fakeArgs reads the flags before, between and after the file arguments.
func fakeArgs(args []string) (req fakeRequest, err error) {
	flags := flag.NewFlagSet("fake", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	seeded := false
	check := flags.Bool("check", false, "compare data files with their manifests")
	flags.Func("seed", "seed of the fake values", func(s string) error {
		n, err := strconv.ParseInt(s, 10, 64)
		req.opt.Seed, seeded = n, true
		return err
	})
	flags.Func("keep", "name of a field to leave as it is", func(s string) error {
		req.opt.Keep = append(req.opt.Keep, s)
		return nil
	})
	flags.BoolVar(&req.text, "text", false, "read plain text")
	flags.StringVar(&req.home, "home", "", "config directory, for a plain text")
	jsonl := flags.Bool("jsonl", false, "read one JSON value on each line")
	flags.Func("out", "data file to write, with a manifest beside it", func(s string) error {
		req.out = &s
		return nil
	})
	var files []string
	for {
		if err := flags.Parse(args); err != nil {
			return req, errUsage
		}
		if flags.NArg() == 0 {
			break
		}
		files = append(files, flags.Arg(0))
		args = flags.Args()[1:]
	}
	if req.home != "" && !req.text || req.text && (*check || *jsonl || req.out != nil || req.opt.Keep != nil) {
		return req, errUsage
	}
	if *check {
		if seeded || *jsonl || req.out != nil || req.opt.Keep != nil || len(files) == 0 {
			return req, errUsage
		}
		for _, name := range files {
			if _, ok := manifest.Name(name); !ok {
				return req, errUsage
			}
		}
		req.check = files
		return req, nil
	}
	if !seeded || len(files) != 1 {
		return req, errUsage
	}
	req.file = files[0]
	req.opt.JSONL = *jsonl || !req.text && strings.HasSuffix(req.file, ".jsonl")
	return req, nil
}

// readInput reads a file, or standard input for "-".
func (a app) readInput(file string) ([]byte, error) {
	if file == "-" {
		return readBounded(a.stdin)
	}
	f, err := os.Open(a.abs(file))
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
