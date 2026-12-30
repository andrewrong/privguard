// Command privguard keeps private data out of git remotes.
//
//	privguard scan [--home dir] <dir>              before a first publication
//	privguard check-text [--home dir]              text on standard input
//	privguard check-push [--home dir] [remote url] as a git pre-push hook
//	privguard fake --seed N [--keep field]... [--jsonl] [--out name.fake.json[l]] <file|->
//	                                               fake data from a JSON document
//	privguard fake --text --seed N [--home dir] <file|->
//	                                               the same from a plain text
//	privguard fake --check <file>...               fake data files against their
//	                                               manifests
//	privguard vault refresh [--home dir] <name>    fingerprint the values a
//	                                               configured command prints
//	privguard review [--home dir] [--full] [dir]   give new commits to a
//	                                               configured model command
//	privguard review dismiss [--home dir] <id>...  do not report these again
//	privguard install --dir dir [--home dir]       git hooks that check every push
//	privguard doctor [--home dir]                  which repositories are checked,
//	                                               and who can see them on GitHub
//	privguard selftest [--unsampled]               the exam built into the program
//	privguard compare --old-home dir [--home dir] [--old-allow file] [--allow file] <dir>...
//	privguard compare --old-program path [--home dir] <dir>...
//	                                               what a change or an upgrade
//	                                               refuses less
//
// Exit 0: clean; 1: a finding; 2: the check could not be done. review also has
// 3: the model gave no usable answer; 4: not everything was read. doctor has
// 1: a problem; 4: something could not be found out. compare has 1: something is
// weaker. Output names rule, commit,
// file, line and the fix, never the matched text.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/memo"
)

const usage = `usage:
  privguard scan [--home dir] <dir>
  privguard check-text [--home dir] < text
  privguard check-push [--home dir] [remote url] < pre-push lines
  privguard fake --seed N [--keep field]... [--jsonl] [--out name.fake.json[l]] <file|->
  privguard fake --text --seed N [--home dir] <file|->
  privguard fake --check <name.fake.json[l]>...
  privguard vault refresh [--home dir] <name>
  privguard review [--home dir] [--full] [dir]
  privguard review dismiss [--home dir] <id>...
  privguard install --dir dir [--home dir]
  privguard doctor [--home dir]
  privguard selftest [--unsampled]
  privguard compare --old-home dir [--home dir] [--old-allow file] [--allow file] <dir>...
  privguard compare --old-program path [--home dir] <dir>...`

const (
	exitClean   = 0
	exitFinding = 1
	exitError   = 2
)

// maxText bounds the input check-text and fake read; longer input is a tool error.
const maxText = 16 << 20

// app is the process surroundings of one run.
type app struct {
	dir            string
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	now            func() time.Time
	// withTimeout limits how long a configured command may run.
	withTimeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)
	// exams are the exam files of selftest; nil: those built in.
	exams fs.FS
	// transport carries the requests of doctor to GitHub.
	transport http.RoundTripper
	// unnamedVaults: messages do not say which [[vault]] they are about.
	unnamedVaults bool
}

func main() {
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "privguard:", err)
		os.Exit(exitError)
	}
	os.Exit(run(app{dir: dir, stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv,
		now: time.Now, withTimeout: context.WithTimeout, transport: http.DefaultTransport}, os.Args[1:]))
}

func run(a app, args []string) int {
	ctx := withLocations(context.Background())
	if len(args) == 0 {
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	cmd := args[0]
	switch cmd {
	case "fake": // only --text reads a config, and needs none
		return a.fake(ctx, args[1:])
	case "vault": // it needs no repository
		return a.vault(ctx, args[1:])
	case "review": // it has flags and exit codes of its own
		return a.review(ctx, args[1:])
	case "install": // it judges nothing
		return a.install(ctx, args[1:])
	case "doctor": // it judges no content
		return a.doctor(ctx, args[1:])
	case "selftest": // it reads no config
		return a.selftest(ctx, args[1:])
	case "compare": // it has two config directories
		return a.compare(ctx, args[1:])
	}
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home := flags.String("home", "", "config directory")
	err := flags.Parse(args[1:])
	if *home == "" {
		*home = a.getenv(homeEnv)
	}
	rest := flags.Args()
	var found []privguard.Finding
	switch {
	case err == nil && cmd == "scan" && len(rest) == 1:
		found, err = a.scan(ctx, *home, rest[0])
	case err == nil && cmd == "check-text" && len(rest) == 0:
		found, err = a.checkText(ctx, *home)
	case err == nil && cmd == "check-push" && len(rest) <= 2: // git passes the remote's name and URL
		found, err = a.checkPush(ctx, *home)
	default:
		fmt.Fprintln(a.stderr, usage)
		return exitError
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "privguard %s: not checked: %v\n", cmd, err)
		return exitError
	}
	if len(found) == 0 {
		return exitClean
	}
	report(a.stdout, found)
	return exitFinding
}

// report prints one line per distinct finding and how to fix each kind.
func report(w io.Writer, found []privguard.Finding) {
	var lines, fixes []string
	for _, f := range found {
		lines = append(lines, f.String())
		fixes = append(fixes, fix(f.Kind))
	}
	slices.Sort(lines)
	slices.Sort(fixes)
	lines, fixes = slices.Compact(lines), slices.Compact(fixes)
	for _, l := range slices.Concat(lines, fixes, privguard.ImageNotes(found)) {
		fmt.Fprintln(w, l)
	}
	fmt.Fprintf(w, "privguard: refused, %d finding(s). Each commit is judged on its own: rewrite the commit that holds the value; "+
		"a later commit that removes it is not enough. A public or unregistered repository honours no allow marker.\n", len(lines))
}

// fix is the advice for a kind; path-<kind> and ref-<kind> are text rules
// applied to a file or ref name.
func fix(kind string) string {
	if h := privguard.Hint(kind); h != "" {
		return "fix: " + kind + " is " + h
	}
	if _, inner, ok := strings.Cut(kind, "-"); ok {
		if h := privguard.Hint(inner); h != "" {
			return "fix: " + kind + ": rename it, the name holds " + h
		}
	}
	return "fix: " + kind + ": remove the value from the commit that holds it"
}

func (a app) warnNoWords(s settings) {
	if len(s.words) == 0 {
		fmt.Fprintln(a.stderr, "privguard: warning: the words lists are empty; only the built-in rules run (private repository)")
	}
}

// loadVault reads the fingerprints of every [[vault]]; it runs no command. One
// that was never refreshed is an error when strict, otherwise a warning; one
// that is due for a refresh is a warning.
func (a app) loadVault(home string, strict bool) (*privguard.Vault, error) {
	known, err := privguard.LoadVault(home)
	if err != nil {
		if a.unnamedVaults {
			err = namelessVault(err)
		}
		return nil, err
	}
	for _, name := range known.Missing() {
		called, argument := a.vaultCalled(name)
		text := fmt.Sprintf("%s has no fingerprints yet; run: privguard vault refresh %s", called, argument)
		if strict {
			return nil, errors.New(text)
		}
		fmt.Fprintln(a.stderr, "privguard: warning: "+text+" (private repository)")
	}
	for _, v := range known.Stale(a.now()) {
		called, argument := a.vaultCalled(v.Name)
		fmt.Fprintf(a.stderr, "privguard: warning: %s was last refreshed %s, longer ago than its max_age_days; run: privguard vault refresh %s\n",
			called, v.Refreshed.UTC().Format(time.DateOnly), argument)
	}
	return known, nil
}

// vaultCalled is what a message calls the vault name, and what it gives
// "vault refresh" as its argument.
func (a app) vaultCalled(name string) (called, argument string) {
	if a.unnamedVaults {
		return "a [[vault]]", "<name>"
	}
	return fmt.Sprintf("vault %q", name), name
}

// checkPush judges the repository that is being pushed: in a hook git names it
// in GIT_DIR, and the current directory may belong to another one.
func (a app) checkPush(ctx context.Context, home string) ([]privguard.Finding, error) {
	at := location{dir: a.dir, gitDir: a.getenv("GIT_DIR")}
	check, err := a.pushCheck(ctx, home, at)
	if err != nil {
		return nil, err
	}
	refs, err := privguard.ParsePushRefs(a.stdin)
	if err != nil {
		return nil, err
	}
	err = check.Check(ctx, a.dir, refs)
	var refused *privguard.Refusal
	if errors.As(err, &refused) {
		return refused.Findings, nil
	}
	return nil, err
}

// pushCheck is how check-push judges the repository at. Its error says why a
// push of it cannot be judged, and is refused for that.
func (a app) pushCheck(ctx context.Context, home string, at location) (privguard.PushCheck, error) {
	var none privguard.PushCheck
	s, err := a.resolve(ctx, home, at)
	if err != nil {
		return none, err
	}
	a.warnNoWords(s)
	// A push of deletions only reaches no git command in Check.
	if _, err := commonDir(ctx, at); err != nil {
		return none, err
	}
	known, err := a.loadVault(home, s.strict())
	if err != nil {
		return none, err
	}
	return privguard.PushCheck{Terms: s.words, NoMarkers: s.strict(), Approved: s.approved(), Types: s.Types, Vault: known, GitDir: at.gitDir,
		WarnNewTypes: !s.strict(), // only a repository registered as private
		Warn:         func(text string) { fmt.Fprintln(a.stderr, text) }}, nil
}

// checkText judges text of no file, so no allow marker applies to it.
func (a app) checkText(ctx context.Context, home string) ([]privguard.Finding, error) {
	sc, err := a.textScanner(ctx, home)
	if err != nil {
		return nil, err
	}
	text, err := readBounded(a.stdin)
	if err != nil {
		return nil, err
	}
	return sc.ScanText("stdin", string(text)), nil
}

// textScanner has the words and the vaults of home that apply to a text.
func (a app) textScanner(ctx context.Context, home string) (*privguard.Scanner, error) {
	s, err := a.resolve(ctx, home, location{dir: a.dir})
	if err != nil {
		return nil, err
	}
	a.warnNoWords(s)
	known, err := a.loadVault(home, s.strict())
	if err != nil {
		return nil, err
	}
	return privguard.New(privguard.Config{Literals: s.words, NoMarkers: true, Vault: known})
}

// scan judges a repository as a first publication; it needs the words lists
// whatever the visibility.
func (a app) scan(ctx context.Context, home, dir string) ([]privguard.Finding, error) {
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(a.dir, dir)
	}
	// The check and the reminders list the same commits.
	ctx = memo.With[memo.Listing](ctx)
	s, err := a.resolve(ctx, home, location{dir: dir})
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(a.stderr, "privguard scan: words loaded: %d global%s\n", s.global, s.projectCount(home))
	if len(s.words) == 0 {
		return nil, errors.New("the words lists are missing or empty; a first publication is not judged without them")
	}
	known, err := a.loadVault(home, true)
	if err != nil {
		return nil, err
	}
	check := privguard.PublicationCheck{Terms: s.words, Approved: s.approved(), Vault: known}
	found, err := check.Check(ctx, dir)
	if err != nil {
		return nil, err
	}
	a.remind(ctx, dir, check)
	return found, nil
}

// remind says on stderr where the test data at HEAD holds precise amounts and
// which fake data there does not match its manifest. It never changes the
// result of the scan, also when it cannot be done.
func (a app) remind(ctx context.Context, dir string, check privguard.PublicationCheck) {
	for _, reminder := range []func(context.Context, string) (string, error){check.PreciseAmounts, check.StaleFakes} {
		text, err := reminder(ctx, dir)
		switch {
		case err != nil:
			fmt.Fprintf(a.stderr, "privguard scan: reminder not checked: %v\n", err)
		case text != "":
			fmt.Fprintln(a.stderr, text)
		}
	}
}
