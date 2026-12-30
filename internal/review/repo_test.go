package review

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/testrepo"
)

// j joins the pieces of a value that the rules refuse.
func j(parts ...string) string { return strings.Join(parts, "") }

// repos is the git of the tests of this package.
var repos testrepo.Set

func TestMain(m *testing.M) {
	os.Exit(repos.Run(m))
}

type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) repo {
	t.Helper()
	r := repo{t: t, dir: t.TempDir()}
	repos.Copy(t, "empty", func(dirs map[string]string) {
		repo{t: t, dir: dirs["work"]}.git("init", "-q", "-b", "main")
	}, testrepo.Part{Name: "work", To: r.dir})
	return r
}

func (r repo) run(args ...string) (string, error) {
	const address, date = "bot@users.noreply.example", "2000-01-01T00:00:00Z"
	cmd := repos.Command(r.dir, append(privguard.ScrubbedGitEnv(),
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL="+address, "GIT_AUTHOR_DATE="+date,
		"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL="+address, "GIT_COMMITTER_DATE="+date), args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (r repo) git(args ...string) string {
	r.t.Helper()
	out, err := r.run(args...)
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

func (r repo) write(name, body string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// commit writes files ("name", "content", ...) and returns the new commit.
func (r repo) commit(message string, files ...string) string {
	r.t.Helper()
	for i := 0; i < len(files); i += 2 {
		r.write(files[i], files[i+1])
	}
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", message)
	return r.git("rev-parse", "HEAD")
}

func (r repo) collect(req Request) *Material {
	r.t.Helper()
	req.Dir = r.dir
	m, err := Collect(context.Background(), req)
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

// lines are the lines of the material as "name:number:text"; a message has
// the name "message".
func lines(m *Material) []string {
	var out []string
	for _, b := range m.Blocks {
		name := b.Name
		if b.Message {
			name = "message"
		}
		for _, l := range b.Lines {
			out = append(out, fmt.Sprintf("%s:%d:%s", name, l.Number, l.Text))
		}
	}
	return out
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}
