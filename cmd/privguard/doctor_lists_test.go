package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDoctorReportsWordsAndVault(t *testing.T) {
	// covers: A5
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	open, notes, diary := "root 1: open", "root 1: notes", "root 1: diary"
	c.project("open")
	repos := entry("notes", c.project("notes"), "private") + entry("diary", c.project("diary"), "private")
	c.config(repos)
	global := filepath.Join(c.home, "words", "global.txt")

	c.doctor().wantNone(t, open, "words")
	if err := os.Remove(global); err != nil {
		t.Fatal(err)
	}
	write(t, c.home, "words/notes.txt", word+"\n")
	write(t, c.home, "words/diary.txt", "# nothing yet\n")
	r := c.doctor()
	r.want(t, "no global list", 1)
	r.wantLine(t, open, "problem:", "refused", "global words list is missing")
	r.wantNone(t, notes, "words") // its own list is enough
	r.wantLine(t, diary, "hint:", "global words list is missing", "own words list is empty")

	write(t, c.home, "words/global.txt", "# nothing yet\n\n")
	r = c.doctor()
	r.want(t, "an empty global list", 1)
	r.wantLine(t, open, "problem:", "refused", "global words list is empty")
	write(t, c.home, "words/global.txt", word+"\n")
	if err := os.Remove(filepath.Join(c.home, "words", "diary.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(c.home, "words", "diary.txt"), 0o700); err != nil {
		t.Fatal(err)
	}
	r = c.doctor()
	r.want(t, "a list that cannot be read", 1)
	r.wantLine(t, diary, "problem:", "refused", "own words list cannot be read")
	r.wantNone(t, open, "words")
	if err := os.Remove(filepath.Join(c.home, "words", "diary.txt")); err != nil {
		t.Fatal(err)
	}

	// The vaults are those of every repository.
	const config = "config directory"
	marker := filepath.Join(c.base, "ran")
	sources := ""
	for _, name := range []string{"fresh", "stale", "never", "broken"} {
		sources += fmt.Sprintf("[[vault]]\nname = %q\ncommand = [\"touch\", %q]\nmax_age_days = 7\n", name, marker)
	}
	c.config(repos + sources)
	fill(t, c.home, "fresh", refreshedAt.Add(-6*24*time.Hour), total)
	fill(t, c.home, "stale", refreshedAt.Add(-8*24*time.Hour), accountText)
	write(t, c.home, "vault/broken.fp", "nonsense\n")
	r = c.doctor()
	r.want(t, "vaults", 1)
	r.wantLine(t, config, "problem:", `"never"`, "never refreshed")
	r.wantLine(t, config, "hint:", `"stale"`, "1999-12-25", "max_age_days")
	r.wantLine(t, config, "problem:", `"broken"`, "damaged")
	r.wantNone(t, config, "fresh\"")
	if strings.Contains(r.out, "nonsense") {
		t.Errorf("the output repeats a file:\n%s", r.out)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a source command was run: %v", err)
	}

	// What a rule, a words list or a vault matches in a path is masked, also
	// when another vault is damaged.
	write(t, c.home, "words/global.txt", "nothing\n")
	for _, name := range []string{word, email, accountText} {
		c.project("odd/" + name)
	}
	r = c.doctor()
	r.want(t, "paths", 1, "root 1: odd/[redacted:owner-literal]", "root 1: odd/[redacted:email]", "root 1: odd/[redacted:real-data]")
	r.tellsNothing(t, "paths")
}

func TestDoctorNamesUnreadableTerms(t *testing.T) {
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	c.config(entry("notes", c.project("notes"), "private"))
	const title = "root 1: notes"
	// Not UTF-8: a byte that starts no character.
	bad := word + "\xff\n"

	write(t, c.home, "words/global.txt", bad)
	write(t, c.home, "words/notes.txt", word+"\n")
	r := c.doctor()
	r.want(t, "a global list that is not UTF-8", 1)
	r.wantLine(t, title, "problem:", "global words list cannot be read (it is not UTF-8)", "own words list is filled")

	write(t, c.home, "words/global.txt", word+"\n")
	write(t, c.home, "words/notes.txt", bad)
	r = c.doctor()
	r.want(t, "an own list that is not UTF-8", 1)
	r.wantLine(t, title, "problem:", "global words list is filled", "own words list cannot be read (it is not UTF-8)")
}
