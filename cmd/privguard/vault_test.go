package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andrewrong/privguard/internal/vault"
)

// The test binary plays the source command when this variable is set: it
// writes the two other variables to stdout and stderr and ends as it says.
const (
	sourceMode   = "PRIVGUARD_TEST_SOURCE" // exit status, "block" or "flood[-block]"
	sourceOut    = "PRIVGUARD_TEST_STDOUT"
	sourceErr    = "PRIVGUARD_TEST_STDERR"
	sourceMarker = "ran" // each run writes its arguments there, in the working directory

	// The test binary as the old program of compare: it is privguard itself in
	// mode "privguard"; otherwise it finds what the probe repository holds, and
	// writes where that is to probedMarker, unless unprobed is set.
	unprobed     = "PRIVGUARD_TEST_UNPROBED"
	probedMarker = "probed"
	lazyMarker   = "lazy" // the GIT_NO_LAZY_FETCH of the last run
)

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == modelArg {
		playModel(os.Args[2])
	}
	if os.Getenv(selftestMode) != "" {
		playSelftest()
	}
	mode := os.Getenv(sourceMode)
	if mode == "" {
		os.Exit(repos.Run(m))
	}
	playSource(mode)
}

// answerProbe plays a privguard that is given the probe repository of compare.
func answerProbe() {
	if os.Getenv(unprobed) != "" || len(os.Args) != 5 || os.Args[1] != "scan" {
		return
	}
	dir := os.Args[4]
	if _, err := os.Stat(filepath.Join(dir, "probe.txt")); err != nil {
		return
	}
	if err := os.WriteFile(probedMarker, []byte(dir+"\n"+os.Args[3]), 0o600); err != nil {
		os.Exit(92)
	}
	_, _ = os.Stdout.WriteString("probe.txt:1: email [P2]\nprivguard: refused, 1 finding(s). Fake.\n")
	os.Exit(1)
}

func playSource(mode string) {
	if mode == "privguard" {
		main()
	}
	answerProbe()
	if err := os.WriteFile(sourceMarker, []byte(strings.Join(os.Args[1:], "\n")), 0o600); err != nil {
		os.Exit(90)
	}
	if err := os.WriteFile(lazyMarker, []byte(os.Getenv("GIT_NO_LAZY_FETCH")), 0o600); err != nil {
		os.Exit(93)
	}
	_, _ = os.Stdout.WriteString(os.Getenv(sourceOut))
	_, _ = os.Stderr.WriteString(os.Getenv(sourceErr))
	switch mode {
	case "flood", "flood-block": // more than the output limit
		line := bytes.Repeat([]byte("\n"), 1<<20)
		for range 65 {
			if _, err := os.Stdout.Write(line); err != nil {
				break
			}
		}
		if mode == "flood" {
			os.Exit(0)
		}
		block()
	case "block":
		block()
	}
	code, err := strconv.Atoi(mode)
	if err != nil {
		os.Exit(91)
	}
	os.Exit(code)
}

// block waits until the process is killed.
func block() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1)
	<-signals
}

// source makes the command of the next refresh behave so.
func source(t *testing.T, mode, stdout, stderr string) {
	t.Helper()
	t.Setenv(sourceMode, mode)
	t.Setenv(sourceOut, stdout)
	t.Setenv(sourceErr, stderr)
}

// sourceHome is a config directory with the vault "example", whose command is
// the test binary.
func sourceHome(t *testing.T, more ...string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	lines := append([]string{`name = "example"`, "command = ['" + self + "']"}, more...)
	return newHome(t, "version = 1\n"+vaultBlock(lines...), "")
}

var refreshedAt = time.Date(2000, 1, 2, 3, 4, 5, 0, time.UTC)

// refreshWith runs "vault refresh" outside any repository, with the command's
// deadline made by withTimeout.
func refreshWith(t *testing.T, home string,
	withTimeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)) result {
	t.Helper()
	var out, errs bytes.Buffer
	code := run(app{dir: t.TempDir(), stdin: strings.NewReader(""), stdout: &out, stderr: &errs,
		getenv: func(string) string { return "" }, now: func() time.Time { return refreshedAt },
		withTimeout: withTimeout}, []string{"vault", "refresh", "--home", home, "example"})
	return result{code, out.String(), errs.String()}
}

func refresh(t *testing.T, home string) result {
	t.Helper()
	return refreshWith(t, home, noDeadline)
}

// noDeadline lets the command run as long as it likes.
func noDeadline(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
	return context.WithCancel(ctx)
}

// known is the categories under which the vault "example" holds value.
func known(t *testing.T, home, value string) string {
	t.Helper()
	v, err := vault.Open(home, "example")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(v.Match(value), " ")
}

func TestVaultRefreshStoresFingerprints(t *testing.T) {
	// covers: A1
	home := sourceHome(t)
	// Invented values: two long enough, one of them twice, and two too short.
	source(t, "0", "account\t"+"FAKE"+"-700123\n\ntotal-2\t8,642,135.70\r\ntotal-2\t8642135.7\nname\tnobody\ncount\t42", "noise\n")
	var limit time.Duration
	got := refreshWith(t, home, func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		limit = d
		return noDeadline(ctx, d)
	})
	want := result{0, "privguard vault refresh: read 5, accepted 3, new 2, too short 2\n", ""}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if limit != 120*time.Second {
		t.Errorf("the default time limit is %v", limit)
	}
	for value, category := range map[string]string{"FAKE" + "-700123": "account", "8642135.7": "total-2", "nobody": ""} {
		if found := known(t, home, value); found != category {
			t.Errorf("%q is known as %q, want %q", value, found, category)
		}
	}
	v, err := vault.Open(home, "example")
	if err != nil {
		t.Fatal(err)
	}
	if at, ok := v.LastRefresh(); !ok || !at.Equal(refreshedAt) {
		t.Errorf("refreshed at %v, %v", at, ok)
	}

	home = sourceHome(t, "timeout_seconds = 7")
	refreshWith(t, home, func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		limit = d
		return noDeadline(ctx, d)
	}).want(t, "configured limit", 0)
	if limit != 7*time.Second {
		t.Errorf("the configured time limit is %v", limit)
	}
}

// vaultFiles is the content of every file of the vault directory.
func vaultFiles(t *testing.T, home string) map[string]string {
	t.Helper()
	dir := filepath.Join(home, "vault")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(data)
	}
	return files
}

// expired is a deadline that has already passed.
func expired(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
	return context.WithDeadline(ctx, time.Unix(0, 0))
}

func TestVaultRefreshFailureLeavesStoreUntouched(t *testing.T) {
	// covers: A3
	home := sourceHome(t)
	source(t, "0", "account\t700123456\n", "")
	refresh(t, home).want(t, "first", 0)
	before := vaultFiles(t, home)
	if len(before) != 2 {
		t.Fatalf("expected the key and one fingerprint file, got %d files", len(before))
	}
	unchanged := func(name string, got result, says ...string) {
		t.Helper()
		got.want(t, name, 2, append(says, "nothing stored")...)
		if got.out != "" {
			t.Errorf("%s: stdout %q", name, got.out)
		}
		if after := vaultFiles(t, home); !maps.Equal(before, after) {
			t.Errorf("%s: the vault changed", name)
		}
	}
	const good = "account\t800123456\n"
	for name, c := range map[string]struct{ mode, out, says string }{
		"exit status":          {"3", good, "exit status 3"},
		"no tab":               {"0", good + "\nplain text\n", "line 3"},
		"three columns":        {"0", good + "account\t900123456\tmore\n", "line 2"},
		"no category":          {"0", "\t900123456\n", "line 1"},
		"no value":             {"0", good + "account\t\n", "line 2"},
		"upper-case category":  {"0", good + "Account\t900123456\n", "line 2"},
		"underscore":           {"0", good + "account_id\t900123456\n", "line 2"},
		"columns swapped":      {"0", good + "900123456\taccount\n", "line 2"},
		"no output":            {"0", "", "no value"},
		"only short values":    {"0", "account\t42\nname\tnobody\n", "no value"},
		"output over 64 MiB":   {"flood", good, "64 MiB"},
		"failure and bad line": {"1", "plain text\n", "exit status 1"},
	} {
		source(t, c.mode, c.out, "")
		unchanged(name, refresh(t, home), c.says)
	}
	source(t, "block", good, "")
	unchanged("timeout", refreshWith(t, home, expired), "time limit")

	source(t, "0", good, "")
	missing := filepath.Join(t.TempDir(), "no-such-program")
	write(t, home, "config.toml", "version = 1\n"+vaultBlock(`name = "example"`, "command = ['"+missing+"']"))
	unchanged("cannot start", refresh(t, home), "cannot be started")

	// A failed first refresh creates nothing.
	home = sourceHome(t)
	source(t, "3", good, "")
	refresh(t, home).want(t, "first fails", 2)
	if _, err := os.Stat(filepath.Join(home, "vault")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a failed refresh made the vault directory: %v", err)
	}
}

func TestVaultRefreshKeepsOldEntries(t *testing.T) {
	// covers: A2
	home := sourceHome(t)
	source(t, "0", "account\t700123456\naccount\t800123456\n", "")
	refresh(t, home).want(t, "first", 0, "new 2")
	source(t, "0", "account\t800123456\naccount\t900123456\n", "")
	refresh(t, home).want(t, "second", 0, "read 2, accepted 2, new 1,")
	for _, value := range []string{"700123456", "800123456", "900123456"} {
		if got := known(t, home, value); got != "account" {
			t.Errorf("%q is known as %q", value, got)
		}
	}
}

func TestVaultRefreshNeverPrintsValues(t *testing.T) {
	// covers: A4
	const value, shortValue, noise = "700123456", "zqshort", "zqstderr-800123456"
	home := sourceHome(t)
	good := "account\t" + value + "\nname\t" + shortValue + "\n"
	quiet := func(name string, got result) {
		t.Helper()
		for _, secret := range []string{value, shortValue, noise} {
			if strings.Contains(got.out+got.err, secret) {
				t.Errorf("%s: the output repeats a value:\n%s%s", name, got.out, got.err)
			}
		}
	}
	for name, c := range map[string]struct{ mode, out string }{
		"success":         {"0", good},
		"failure":         {"1", good},
		"no tab":          {"0", good + value + "\n"},
		"swapped columns": {"0", value + "\taccount\n"},
		"value as word":   {"0", shortValue + "_x\t" + value + "\n"},
		"nothing to keep": {"0", "name\t" + shortValue + "\n"},
		"too much":        {"flood", good},
	} {
		source(t, c.mode, c.out, noise)
		quiet(name, refresh(t, home))
	}
	source(t, "block", good, noise)
	quiet("timeout", refreshWith(t, home, expired))
}

// A command that is still running is killed as soon as it has printed too much.
func TestVaultRefreshKillsFloodingCommand(t *testing.T) {
	home := sourceHome(t)
	source(t, "flood-block", "", "")
	refresh(t, home).want(t, "flood", 2, "64 MiB")
}

func TestVaultRefreshUsage(t *testing.T) {
	// covers: A5
	home := sourceHome(t)
	source(t, "0", "account\t700123456\n", "")
	ran := filepath.Join(home, sourceMarker)
	dir := t.TempDir()
	for name, c := range map[string]struct {
		args []string
		says string
	}{
		"no subcommand":      {[]string{"vault"}, "usage"},
		"unknown subcommand": {[]string{"vault", "drop", "--home", home, "example"}, "usage"},
		"no name":            {[]string{"vault", "refresh", "--home", home}, "usage"},
		"two names":          {[]string{"vault", "refresh", "--home", home, "example", "example"}, "usage"},
		"unknown flag":       {[]string{"vault", "refresh", "--force", "example"}, "usage"},
		"no home":            {[]string{"vault", "refresh", "example"}, "PRIVGUARD_HOME"},
		"not configured":     {[]string{"vault", "refresh", "--home", home, "other"}, "no [[vault]]"},
		"other case":         {[]string{"vault", "refresh", "--home", home, "Example"}, "no [[vault]]"},
	} {
		invoke(t, dir, "", nil, c.args...).want(t, name, 2, c.says)
		if _, err := os.Stat(ran); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: the command ran (%v)", name, err)
		}
	}
	// The mark does appear when the command runs.
	refresh(t, home).want(t, "configured", 0)
	if _, err := os.Stat(ran); err != nil {
		t.Errorf("the command left no mark: %v", err)
	}
}
