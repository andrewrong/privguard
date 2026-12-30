package testrepo

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Part is one directory of a template and the place its copy goes to.
type Part struct {
	Name, To string
}

// mark stands in a template for the directory of the part name, so that no
// template holds the path of the place it was built in.
func mark(name string) []byte { return []byte("@testrepo:" + name + "@") }

// Copy puts a copy of the template kind at the place of every part. The first
// call of a kind builds the template: build makes every part under dirs, by
// name. A copy starts no git.
func (s *Set) Copy(t testing.TB, kind string, build func(dirs map[string]string), parts ...Part) {
	t.Helper()
	template := s.template(t, kind, build, parts)
	for _, p := range parts {
		from := filepath.Join(template, p.Name)
		if err := copyTree(from, p.To, func(content []byte) []byte {
			for _, o := range parts {
				content = bytes.ReplaceAll(content, mark(o.Name), []byte(o.To))
			}
			return content
		}); err != nil {
			t.Fatalf("copy the template: %v", err)
		}
	}
}

type template struct {
	mu  sync.Mutex
	dir string // empty until it is built
}

func (s *Set) entry(kind string) *template {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kinds[kind] == nil {
		s.kinds[kind] = &template{}
	}
	return s.kinds[kind]
}

// template is the directory of the built template kind.
func (s *Set) template(t testing.TB, kind string, build func(map[string]string), parts []Part) string {
	t.Helper()
	e := s.entry(kind)
	// A build that fails the test leaves the template for the next caller to
	// build; the deferred unlock lets it.
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.dir != "" {
		return e.dir
	}
	dir, err := os.MkdirTemp(s.root, "kind-")
	if err != nil {
		t.Fatal(err)
	}
	dirs := map[string]string{}
	for _, p := range parts {
		dirs[p.Name] = filepath.Join(dir, p.Name)
		if err := os.Mkdir(dirs[p.Name], 0o777); err != nil {
			t.Fatal(err)
		}
	}
	build(dirs)
	if err := unplace(dir, dirs); err != nil {
		t.Fatalf("make the template: %v", err)
	}
	e.dir = dir
	return dir
}

// unplace replaces the paths of the parts in every file below dir by marks.
func unplace(dir string, dirs map[string]string) error {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		changed := content
		for name, part := range dirs {
			changed = bytes.ReplaceAll(changed, []byte(part), mark(name))
		}
		if bytes.Contains(changed, []byte(dir)) || bytes.Contains(changed, []byte(resolved)) {
			return fmt.Errorf("%s holds a path of the template", path)
		}
		if bytes.Equal(changed, content) {
			return nil
		}
		return os.WriteFile(path, changed, 0o600)
	})
}

// copyTree copies the directory from to the directory to, with the modes, and
// passes the content of every file through edit.
func copyTree(from, to string, edit func([]byte) []byte) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			err := os.Mkdir(target, info.Mode().Perm())
			// The destination itself may be there already, as for git init.
			if rel == "." && errors.Is(err, fs.ErrExist) {
				return nil
			}
			if rel == "." && errors.Is(err, fs.ErrNotExist) {
				return os.MkdirAll(target, info.Mode().Perm())
			}
			return err
		case d.Type().IsRegular():
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.WriteFile(target, edit(content), info.Mode().Perm()); err != nil {
				return err
			}
			// Git's objects are read only; the mode passed the umask.
			return os.Chmod(target, info.Mode().Perm())
		}
		return fmt.Errorf("%s is neither a file nor a directory", path)
	})
}
