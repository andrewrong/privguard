package main

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// tree is everything below dir: the mode, the time of the last change and the
// content or target, by path.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var content []byte
		switch {
		case info.Mode().IsRegular():
			content, err = os.ReadFile(path)
		case info.Mode()&fs.ModeSymlink != 0:
			var target string
			target, err = os.Readlink(path)
			content = []byte(target)
		}
		found[path] = fmt.Sprintf("%v %d %x", info.Mode(), info.ModTime().UnixNano(), content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestDoctorIsReadOnly(t *testing.T) {
	// covers: A8
	t.Parallel()
	c := newCheckup(t)
	c.enable()
	dir := c.project("work")
	c.commitAs(dir, email, noreply)
	c.git(dir, "worktree", "add", "-q", "-b", "side", filepath.Join(c.src, "tree"))
	// Files git would refresh its index for.
	touched := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(dir, "a.txt"), touched, touched); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "b.txt", "not committed\n")
	write(t, c.src, "broken/.git", "gitdir: gone\n")
	c.git(c.base, "init", "-q", "--bare", filepath.Join(c.src, "bare.git"))
	c.config(entry("demo", dir, "private") +
		"[[vault]]\nname = \"never\"\ncommand = [\"touch\", \"ran\"]\n[[vault]]\nname = \"filled\"\ncommand = [\"touch\", \"ran\"]\n")
	fill(t, c.home, "filled", refreshedAt, total)

	before := tree(t, c.base)
	c.doctor().want(t, "a bit of everything", 1, "1 finding of author-email;", "not a git repository")
	after := tree(t, c.base)
	if maps.Equal(before, after) {
		return
	}
	for path, was := range before {
		if after[path] != was {
			t.Errorf("%s was changed or removed", path)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s was made", path)
		}
	}
}
