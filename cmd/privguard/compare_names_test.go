package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The name of a [[vault]] is the same in any case: a new writing of it does not
// hide that its command was replaced.
func TestCompareVaultRenamedCaseOnly(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	value := "90000" + "00001"
	old := keyedHome(t, "", value)
	renamed := keyedHome(t, readFile(t, filepath.Join(old, "vault", "key")), value)
	upper := strings.ToUpper(ledgerName)
	// The fingerprint file is named as the config writes the vault, and not every
	// file system finds it under another case: it is renamed with the vault.
	dir := filepath.Join(renamed, "vault")
	if err := os.Rename(filepath.Join(dir, ledgerName+".fp"), filepath.Join(dir, upper+".fp")); err != nil {
		t.Fatal(err)
	}
	config := strings.Replace(ledger, ledgerName, upper, 1)
	write(t, renamed, "config.toml", strings.Replace(config, "export-values", "other-values", 1))

	compareHomes(t, old, renamed, repo).want(t, "renamed and replaced", 1,
		"loosened: the command of 1 [[vault]](s) changed")
}

// Every entry of an allow file needs a why, not only the first one.
func TestCompareRefusesAnyBlankWhy(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	private := newHome(t, registered(repo, "private", ""), word+"\n")
	files := t.TempDir()
	write(t, files, "good.yaml", reasons)
	write(t, files, "bad.yaml", reasons+"  - id: zqsecond\n    why: \"  \"\n")
	good, bad := filepath.Join(files, "good.yaml"), filepath.Join(files, "bad.yaml")

	compareHomes(t, private, private, "--old-allow", bad, "--allow", good, repo).
		want(t, "the old side", 2, "the file of --old-allow")
	compareHomes(t, private, private, "--old-allow", good, "--allow", bad, repo).
		want(t, "the new side", 2, "the file of --allow")
}
