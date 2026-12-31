package main

import (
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
	upper := strings.ToUpper(ledgerName)
	config := strings.Replace(ledger, ledgerName, upper, 1)
	renamed := newHome(t, strings.Replace(config, "export-values", "other-values", 1), word+"\n")
	write(t, renamed, "vault/key", readFile(t, filepath.Join(old, "vault", "key")))
	// The fingerprint file is named as the config writes the vault, and not every
	// file system finds it under another case: the new side has its own, of the
	// new name and with the old content.
	write(t, renamed, "vault/"+upper+".fp", readFile(t, filepath.Join(old, "vault", ledgerName+".fp")))

	got := compareHomes(t, old, renamed, repo)
	got.want(t, "renamed and replaced", 1, "loosened: the command of 1 [[vault]](s) changed")
	if strings.Contains(got.out+got.err, "fingerprint") {
		t.Errorf("fingerprints are reported missing:\n%s%s", got.out, got.err)
	}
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
