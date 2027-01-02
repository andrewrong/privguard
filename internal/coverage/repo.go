package coverage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/andrewrong/privguard"
)

// repo is a repository of two commits: an empty one, and one that adds the
// files. A remote has the first.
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
	commit := func(mark int) {
		// 2000-01-01T00:00:00Z
		fmt.Fprintf(&stream, "commit refs/heads/main\nmark :%d\ncommitter coverage <%s> 946684800 +0000\n", mark, noreply)
		data("coverage\n")
	}
	commit(1)
	// With no remote-tracking ref a push reads the file types of every pushed
	// ref, one start of git for each.
	stream.WriteString("reset refs/remotes/origin/main\nfrom :1\n\n")
	commit(2)
	for _, f := range files {
		// A quoted path: a name may hold what ends an unquoted one.
		fmt.Fprintf(&stream, "M 100644 inline %s\n", quotePath(f.Name))
		data(strings.Join(f.Lines, "\n") + "\n")
	}
	// The ids of the two commits come back with the import, not from another
	// start of git.
	marks := dir + "-marks"
	if _, err := git(ctx, dir, stream.Bytes(), "fast-import", "--quiet", "--export-marks="+marks); err != nil {
		return repo{}, err
	}
	raw, err := os.ReadFile(marks)
	if err != nil {
		return repo{}, err
	}
	ids := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		mark, id, _ := strings.Cut(line, " ")
		ids[mark] = id
	}
	r := repo{dir: dir, base: ids[":1"], head: ids[":2"]}
	if r.base == "" || r.head == "" {
		return repo{}, errors.New("git fast-import: a commit has no id")
	}
	return r, nil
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
