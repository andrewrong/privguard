package main

import (
	"path/filepath"
	"testing"
)

func TestCompareSearchesAssets(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	commit(t, repo, "b.png", "\x89PNG\x00\n"+otherWord+"\x00\n")
	old := newHome(t, "version = 1\n", word+"\n"+otherWord+"\n")
	new := newHome(t, "version = 1\n", word+"\n")
	// The line of the tree at HEAD and that of the history.
	compareHomes(t, old, new, repo).want(t, "a removed word", 1, filepath.Base(repo), "b.png:2: owner-literal", "b.png@")
}
