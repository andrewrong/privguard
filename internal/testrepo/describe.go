package testrepo

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Describe is what a test can see of the repository in dir: the commits with
// their trees, identities and refs, the checked out branch, the configuration
// and the working tree. Ids and dates, which differ between two builds of the
// same repository, are left out. In the result every root (old, name, ...) is
// replaced by its name, so that repositories in different places compare equal.
func (s *Set) Describe(t testing.TB, dir string, env []string, roots ...string) string {
	t.Helper()
	git := func(args ...string) string {
		t.Helper()
		out, err := s.Command(dir, env, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	var b strings.Builder
	b.WriteString("log:\n" + git("log", "--all", "--format=%T|%an|%ae|%cn|%ce|%s|%D"))
	b.WriteString("head: " + git("symbolic-ref", "HEAD"))
	b.WriteString("config:\n" + git("config", "--local", "--list"))
	git("fsck", "--strict", "--no-progress")
	if strings.TrimSpace(git("rev-parse", "--is-bare-repository")) == "true" {
		return strings.NewReplacer(roots...).Replace(b.String())
	}
	b.WriteString("status:\n" + git("status", "--porcelain", "--ignored", "--untracked-files=all"))
	b.WriteString("files:\n")
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		if d.Name() == ".git" {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var content []byte
		if !d.IsDir() {
			if content, err = os.ReadFile(path); err != nil {
				return err
			}
		}
		fmt.Fprintf(&b, "%s %v %q\n", strings.TrimPrefix(path, dir), info.Mode(), content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer(roots...).Replace(b.String())
}
