package coverage

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/andrewrong/privguard"
)

// repo is a repository of two commits: an empty one, and one that adds the
// files.
type repo struct{ dir, base, head string }

// makeRepo makes a repository in a new directory below root. It has no working
// tree: the checks read what is committed.
func makeRepo(ctx context.Context, root string, files []Document) (repo, error) {
	dir, err := os.MkdirTemp(root, "repo-")
	if err != nil {
		return repo{}, err
	}
	// An empty template: no hook or exclude list comes with the repository.
	if _, err := git(ctx, dir, nil, "init", "-q", "--template=", "-b", "main"); err != nil {
		return repo{}, err
	}
	var stream bytes.Buffer
	data := func(content string) { fmt.Fprintf(&stream, "data %d\n%s\n", len(content), content) }
	commit := func() {
		// 2000-01-01T00:00:00Z
		fmt.Fprintf(&stream, "commit refs/heads/main\ncommitter coverage <%s> 946684800 +0000\n", noreply)
		data("coverage\n")
	}
	commit()
	commit()
	for _, f := range files {
		// A quoted path: a name may hold what ends an unquoted one.
		fmt.Fprintf(&stream, "M 100644 inline %s\n", quotePath(f.Name))
		data(strings.Join(f.Lines, "\n") + "\n")
	}
	if _, err := git(ctx, dir, stream.Bytes(), "fast-import", "--quiet"); err != nil {
		return repo{}, err
	}
	out, err := git(ctx, dir, nil, "rev-parse", "HEAD~1", "HEAD")
	if err != nil {
		return repo{}, err
	}
	ids := strings.Fields(out)
	if len(ids) != 2 {
		return repo{}, fmt.Errorf("git rev-parse: %d ids", len(ids))
	}
	return repo{dir: dir, base: ids[0], head: ids[1]}, nil
}

func quotePath(name string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `"`
}

// git runs git with the environment privguard itself uses, so that no setting,
// template or hook of the user applies.
func git(ctx context.Context, dir string, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=" + os.DevNull}, args...)...)
	cmd.Dir = dir
	cmd.Env = privguard.ScrubbedGitEnv()
	cmd.Stdin = bytes.NewReader(stdin)
	var errs strings.Builder
	cmd.Stderr = &errs
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errs.String()))
	}
	return strings.TrimSpace(string(out)), nil
}
