package main

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andrewrong/privguard/internal/vault"
)

const ledgerName = "zq" + "ledger"

const ledger = "version = 1\n[[vault]]\nname = \"" + ledgerName + "\"\ncommand = [\"export-values\"]\n"

// keyedHome is a config directory whose vault holds the fingerprints of values,
// made with key; "" makes one.
func keyedHome(t *testing.T, key string, values ...string) string {
	t.Helper()
	home := newHome(t, ledger, word+"\n")
	if key != "" {
		write(t, home, "vault/key", key)
	}
	v, err := vault.Open(home, ledgerName)
	if err != nil {
		t.Fatal(err)
	}
	var all []vault.Value
	for _, value := range values {
		all = append(all, vault.Value{Category: "zqcategory", Text: value})
	}
	if _, err := v.Add(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), all); err != nil {
		t.Fatal(err)
	}
	return home
}

// covers: A1
func TestCompareVaultContents(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	first, second := "90000"+"00001", "90000"+"00002"
	old := keyedHome(t, "", first, second)
	key := readFile(t, filepath.Join(old, "vault", "key"))
	gone := newHome(t, ledger, word+"\n")
	write(t, gone, "vault/key", key)

	for name, c := range map[string]struct {
		new   string
		code  int
		wants string
	}{
		"the same":    {keyedHome(t, key, first, second), 0, ""},
		"more":        {keyedHome(t, key, first, second, "90000"+"00003"), 0, ""},
		"one less":    {keyedHome(t, key, first), 1, "loosened: 1 fingerprint(s) fewer in the [[vault]]s"},
		"emptied":     {keyedHome(t, key), 1, "loosened: 2 fingerprint(s) fewer in the [[vault]]s"},
		"another key": {keyedHome(t, "", first, second), 1, "loosened: a [[vault]] key changed: 2 old fingerprint(s) no longer match"},
		"no file":     {gone, 2, "loosened: 2 fingerprint(s) fewer in the [[vault]]s"},
	} {
		r := compareHomes(t, old, c.new, repo)
		r.want(t, name, c.code, c.wants)
		for _, secret := range []string{key, "zqcategory", first, second} {
			if strings.Contains(r.out+r.err, secret) {
				t.Errorf("%s: the output repeats %q:\n%s%s", name, secret, r.out, r.err)
			}
		}
	}
}

// covers: A2
func TestCompareTermsUseMatchingRules(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	written := "zq" + "ink"
	old := newHome(t, "version = 1\n", word+"\n"+written+"\n")
	// U+0130 is "i" when lower-cased, but no match of "i".
	dotted := strings.Replace(written, "i", "\u0130", 1)
	compareHomes(t, old, newHome(t, "version = 1\n", word+"\n"+dotted+"\n"), repo).
		want(t, "a look-alike", 1, "loosened: the global words list has 1 word(s) fewer")
	compareHomes(t, old, newHome(t, "version = 1\n", word+"\n"+strings.ToUpper(written)+"\n"), repo).
		want(t, "another case", 0)
}

// covers: A3
func TestCompareUnusedAllowReason(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	files := t.TempDir()
	write(t, files, "one.yaml", reasons)
	write(t, files, "two.yaml", reasons+"  - id: zqunused\n    why: test\n")
	one, two := filepath.Join(files, "one.yaml"), filepath.Join(files, "two.yaml")
	private := newHome(t, registered(repo, "private", ""), word+"\n")
	public := newHome(t, registered(repo, "public", ""), word+"\n")

	r := compareHomes(t, private, private, "--old-allow", one, "--allow", two, repo)
	r.want(t, "an entry more", 1, "loosened: the allow entries have 1 new reason(s)")
	if strings.Contains(r.out+r.err, "zqunused") {
		t.Errorf("the output repeats a reason:\n%s%s", r.out, r.err)
	}
	compareHomes(t, private, private, "--old-allow", two, "--allow", one, repo).want(t, "an entry less", 0)
	compareHomes(t, public, public, "--old-allow", one, "--allow", two, repo).want(t, "a public repository", 0)
}

// covers: A4
func TestCompareReviewTurnedOff(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	const command = "[review]\ncommand = [\"ask-model\"]\n"
	home := func(visibility, review string, more string) string {
		return newHome(t, registered(repo, visibility, review)+more, word+"\n")
	}
	on := home("private", "review = true\n", command)
	const off, gone = "loosened: review is turned off", "loosened: the command of [review] is gone"
	for name, c := range map[string]struct {
		old, new string
		want     string // "": nothing is loosened
	}{
		"true to false":       {on, home("private", "review = false\n", command), off},
		"true to nothing":     {on, home("private", "", command), off},
		"public to false":     {home("public", "", command), home("public", "review = false\n", command), off},
		"public true to none": {home("public", "review = true\n", command), home("public", "", command), off},
		"no command":          {on, home("private", "review = true\n", ""), gone},
		"turned on":           {home("private", "", command), on, ""},
		"never on":            {home("private", "review = false\n", ""), home("private", "", ""), ""},
	} {
		r := compareHomes(t, c.old, c.new, repo)
		if c.want == "" {
			r.want(t, name, 0)
			continue
		}
		r.want(t, name, 1, c.want)
	}
}

// covers: A5
func TestCompareRefusesBadAllowFile(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	private := newHome(t, registered(repo, "private", ""), word+"\n")
	files := t.TempDir()
	write(t, files, "good.yaml", reasons)
	good := filepath.Join(files, "good.yaml")
	for name, body := range map[string]string{
		"an empty file":     "",
		"comments only":     "# none\n",
		"no entry":          "reasons: []\n",
		"no reasons key":    "{}\n",
		"a misspelt key":    "reasons:\n  - id: sample\n    why: test\n    reson: zq\n",
		"a key too many":    reasons + "zqmore: 1\n",
		"no why":            "reasons:\n  - id: sample\n",
		"a second document": reasons + "---\n" + reasons,
		"not yaml":          "reasons: [\n",
	} {
		write(t, files, "bad.yaml", body)
		for _, flag := range []string{"--old-allow", "--allow"} {
			other := map[string]string{"--old-allow": "--allow", "--allow": "--old-allow"}[flag]
			compareHomes(t, private, private, flag, filepath.Join(files, "bad.yaml"), other, good, repo).
				want(t, name+" at "+flag, 2, "the file of "+flag)
		}
	}
	for _, flag := range []string{"--old-allow", "--allow"} {
		compareHomes(t, private, private, flag, "", repo).want(t, "an empty argument of "+flag, 2, "not checked")
	}
}

// covers: A6
func TestCompareProbesOldProgram(t *testing.T) {
	repo := newRepo(t)
	home := newHome(t, "version = 1\n", word+"\n")
	dir := t.TempDir()
	compare := func() result {
		return invoke(t, dir, "", nil, "compare", "--old-program", os.Args[0], "--home", home, repo)
	}

	source(t, "privguard", "", "")
	compare().want(t, "a privguard", 0)

	source(t, "0", "", "")
	compare().want(t, "a program that answers the probe", 0)
	for _, made := range strings.Split(readFile(t, filepath.Join(dir, probedMarker)), "\n") {
		if _, err := os.Stat(made); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the probe left %s behind", made)
		}
	}

	t.Setenv(unprobed, "1")
	for name, c := range map[string]struct{ mode, out string }{
		"another program that says nothing": {"0", ""},
		"nothing found, exit 1":             {"1", ""},
		"something else found":              {"1", "a.txt:1: email [P2]\nprivguard: refused, 1 finding(s). Old.\n"},
		"the probe found, exit 0":           {"0", "probe.txt:1: email [P2]\nprivguard: refused, 1 finding(s). Old.\n"},
		"a failure":                         {"2", ""},
	} {
		source(t, c.mode, c.out, "")
		r := compare()
		r.want(t, name, 2, "not a usable privguard")
		if r.out != "" {
			t.Errorf("%s: printed %q", name, r.out)
		}
	}
}

// covers: A7
func TestCompareDoesNotFetch(t *testing.T) {
	origin := newRepo(t)
	commit(t, origin, "a.txt", "two\n")
	git(t, origin, "config", "uploadpack.allowFilter", "true")
	// The clone has the files of HEAD and lacks "one" of the history.
	parent := t.TempDir()
	git(t, parent, "clone", "-q", "--filter=blob:none", "file://"+origin, "partial")
	partial := filepath.Join(parent, "partial")
	home := newHome(t, "version = 1\n", word+"\n")
	before := fileStates(t, partial)

	compareHomes(t, home, home, partial).want(t, "two config directories", 2, "not checked")
	source(t, "0", "", "")
	dir := t.TempDir()
	invoke(t, dir, "", nil, "compare", "--old-program", os.Args[0], "--home", home, partial).
		want(t, "two programs", 2, "lacks 1 object(s)")
	if _, err := os.Stat(filepath.Join(dir, sourceMarker)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an older program may fetch, and was run on the repository: %v", err)
	}
	if after := fileStates(t, partial); !maps.Equal(before, after) {
		t.Errorf("the repository was changed:\n%v\n%v", before, after)
	}

	invoke(t, dir, "", nil, "compare", "--old-program", os.Args[0], "--home", home, origin).want(t, "a whole repository", 0)
	if got := readFile(t, filepath.Join(dir, lazyMarker)); got != "1" {
		t.Errorf("the old program has GIT_NO_LAZY_FETCH=%q", got)
	}
}

// covers: A8
func TestCompareHidesVaultNames(t *testing.T) {
	first, second := newRepo(t), newRepo(t)
	private := "version = 1\n"
	for i, repo := range []string{first, second} {
		private += "[[repo]]\nname = \"demo" + strconv.Itoa(i) + "\"\npath = '" + repo + "'\nvisibility = \"private\"\n"
	}
	source := "[[vault]]\nname = \"" + ledgerName + "\"\ncommand = [\"export-values\"]\nmax_age_days = 1\n"
	home := func(stored string) string {
		h := newHome(t, private+source, word+"\n")
		if stored != "" {
			write(t, h, "vault/key", strings.Repeat("k", 32))
			write(t, h, "vault/"+ledgerName+".fp", stored)
		}
		return h
	}
	stale := home("privguard-vault 1\nrefreshed 1999-01-01T00:00:00Z\n")
	never := home("")
	damaged := home("zq\n")
	once := func(name string, r result, code int, text string) {
		t.Helper()
		r.want(t, name, code, text)
		if strings.Contains(r.out+r.err, ledgerName) {
			t.Errorf("%s: the output names the vault:\n%s%s", name, r.out, r.err)
		}
		lines := strings.Split(strings.TrimSuffix(r.out+r.err, "\n"), "\n")
		slices.Sort(lines)
		if len(slices.Compact(slices.Clone(lines))) != len(lines) {
			t.Errorf("%s: a line comes twice:\n%s%s", name, r.out, r.err)
		}
	}

	stalest := compareHomes(t, stale, stale, first, second)
	once("a stale vault", stalest, 0, "a [[vault]] was last refreshed 1999-01-01")
	once("a stale vault", stalest, 0, "no remote-tracking ref")
	once("never refreshed", compareHomes(t, never, never, first, second), 2, "a [[vault]] has no fingerprints yet")
	once("damaged", compareHomes(t, damaged, damaged, first), 2, "a [[vault]] cannot be used: the file is damaged")
	once("damaged new side", compareHomes(t, stale, damaged, first), 2, "a [[vault]] cannot be used")
	source2 := func(h string) result {
		return invoke(t, t.TempDir(), "", nil, "compare", "--old-program", os.Args[0], "--home", h, first)
	}
	t.Setenv(sourceMode, "0")
	once("two programs, never refreshed", source2(never), 2, "a [[vault]] has no fingerprints yet")
	once("two programs, damaged", source2(damaged), 2, "a [[vault]] cannot be used")
}
