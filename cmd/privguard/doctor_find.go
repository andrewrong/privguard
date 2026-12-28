package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/andrewrong/privguard/internal/homefile"
)

// place is a directory git works in: the top of a work tree, or a bare
// repository.
type place struct {
	dir    string
	gitDir string // as GIT_DIR names it: .git in dir (a directory or a file), or dir itself
	name   string // the root of [doctor] and the path below it
}

// finder looks for repositories below the roots, in the order of the paths.
// It follows no symbolic link except a root that is one.
type finder struct {
	places []place
	unread []section       // the roots and directories that cannot be read
	seen   map[string]bool // the directories entered, since roots may overlap
	bare   map[string]bool // those of them that are bare repositories

	exclude  []string      // the paths of the configuration, and
	excluded []os.FileInfo // what is there: a path may be written in several ways

	countExcluded, countSkipped int // directories that were not entered
}

func find(cfg doctorConfig) *finder {
	f := &finder{seen: map[string]bool{}, bare: map[string]bool{}}
	for _, path := range cfg.Exclude {
		f.exclude = append(f.exclude, filepath.Clean(path))
		if info, err := os.Stat(path); err == nil {
			f.excluded = append(f.excluded, info)
		}
	}
	for i, root := range cfg.Roots {
		f.walk(i, root)
	}
	return f
}

func (f *finder) walk(i int, root string) {
	target, err := filepath.EvalSymlinks(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		f.unknown(placeName(i, root, root), "the root does not exist")
		return
	case err != nil:
		f.unknown(placeName(i, root, root), "the root cannot be read: %v", homefile.WithoutPath(err))
		return
	case !isDir(target):
		f.unknown(placeName(i, root, root), "the root is not a directory")
		return
	}
	root = target
	if f.belowExcluded(root) {
		f.countExcluded++
		return
	}
	found := func(dir, gitDir string) {
		f.places = append(f.places, place{dir: dir, gitDir: gitDir, name: placeName(i, root, dir)})
	}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			f.unknown(placeName(i, root, path), "the directory cannot be read: %v", homefile.WithoutPath(err))
			return nil
		case path != root && d.Name() == ".git":
			found(filepath.Dir(path), path)
			if d.IsDir() {
				f.countSkipped++
				return fs.SkipDir
			}
			return nil
		case !d.IsDir():
			return nil
		case f.seen[path], f.bare[filepath.Dir(path)] && gitOwn(d.Name()):
			return fs.SkipDir
		}
		f.seen[path] = true
		switch {
		case f.isExcluded(path):
			f.countExcluded++
			return fs.SkipDir
		case path != root && d.Name() == "node_modules":
			f.countSkipped++
			return fs.SkipDir
		}
		if isBare(path) {
			f.bare[path] = true
			found(path, path)
		}
		return nil
	})
}

// isExcluded reports whether the configuration excludes the directory path.
func (f *finder) isExcluded(path string) bool {
	if slices.Contains(f.exclude, path) {
		return true
	}
	if len(f.excluded) == 0 {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && slices.ContainsFunc(f.excluded, func(e os.FileInfo) bool { return os.SameFile(e, info) })
}

// belowExcluded reports whether path is in a directory that is excluded.
func (f *finder) belowExcluded(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if f.isExcluded(dir) {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

func (f *finder) unknown(name, format string, args ...any) {
	s := section{title: name}
	s.add(unknown, format, args...)
	f.unread = append(f.unread, s)
}

// gitOwn reports whether git keeps its own files in the directory name of a
// bare repository. Work trees may lie next to them.
func gitOwn(name string) bool {
	return slices.Contains([]string{"objects", "refs", "logs", "hooks", "info", "worktrees", "modules", "lfs"}, name)
}

// repository is every place that shares one repository, the one that holds it
// first.
type repository struct {
	common string // the common directory
	err    error  // why git cannot tell it
	places []place
}

// repositories merges the places of the same repository.
func repositories(ctx context.Context, places []place) []repository {
	var out []repository
	at := map[string]int{}
	for _, p := range places {
		common, err := commonDir(ctx, location{dir: p.dir, gitDir: p.gitDir})
		i, known := at[common]
		switch {
		case err != nil:
			out = append(out, repository{err: err, places: []place{p}})
		case !known:
			at[common] = len(out)
			out = append(out, repository{common: common, places: []place{p}})
		case sameDir(p.gitDir, common):
			out[i].places = slices.Insert(out[i].places, 0, p)
		default:
			out[i].places = append(out[i].places, p)
		}
	}
	return out
}

// placeName is how the report calls dir. An absolute path would be masked as a
// whole, since it usually lies in a home directory.
func placeName(i int, root, dir string) string {
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		rel = dir
	}
	return fmt.Sprintf("root %d: %s", i+1, rel)
}

// isBare reports whether dir has what git looks for in a git directory.
func isBare(dir string) bool {
	head, err := os.Lstat(filepath.Join(dir, "HEAD"))
	if err != nil || head.IsDir() {
		return false
	}
	for _, name := range []string{"objects", "refs"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}
