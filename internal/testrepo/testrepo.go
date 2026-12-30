// Package testrepo is what the tests of this module share to make git
// repositories. Only test files import it.
package testrepo

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// NoMaintenance is the git configuration that keeps git from starting its
// maintenance or garbage collection. It has to be a configuration file: the
// receiving end of a local push drops settings given in the environment.
const NoMaintenance = "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n"

// Set is the git of one test package. TestMain calls Run of it.
type Set struct {
	starts atomic.Int64
	root   string // the temporary directory of this test process
	config string // the global git configuration of Env

	mu    sync.Mutex
	kinds map[string]*template
}

// Run runs the tests of the package with a temporary directory for the
// templates, which it removes, and returns the exit status.
func (s *Set) Run(m *testing.M) int {
	root, err := os.MkdirTemp("", "privguard-test-templates-")
	if err != nil {
		log.Print(err)
		return 1
	}
	s.root, s.config, s.kinds = root, filepath.Join(root, "gitconfig"), map[string]*template{}
	code := 1
	if err := os.WriteFile(s.config, []byte(NoMaintenance), 0o600); err != nil {
		log.Print(err)
	} else {
		code = m.Run()
	}
	if err := os.RemoveAll(root); err != nil {
		log.Print(err)
		return 1
	}
	return code
}

// Dir is the temporary directory of the templates, for what else a test
// process makes once.
func (s *Set) Dir() string { return s.root }

// Env is env, in which an environment without a global git configuration gets
// that of NoMaintenance.
func (s *Set) Env(env []string) []string {
	out := slices.Clone(env)
	for i, v := range out {
		if v == "GIT_CONFIG_GLOBAL="+os.DevNull {
			out[i] = "GIT_CONFIG_GLOBAL=" + s.config
		}
	}
	return out
}

// Command is a git command in dir with the environment Env(env), counted as a
// start.
func (s *Set) Command(dir string, env []string, args ...string) *exec.Cmd {
	s.starts.Add(1)
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = dir, s.Env(env)
	return cmd
}

// Starts is how many commands Command has made.
func (s *Set) Starts() int64 { return s.starts.Load() }
