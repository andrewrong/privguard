package privguard

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// covers: A5
func TestRelativeDiffStillChecksAll(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n", "sub/b.txt": "one\n"})
	r.git("config", "diff.relative", "true")
	r.commit("work", noreplyAddr, map[string]string{"a.txt": email() + "\n", "sub/b.txt": "x\n" + email() + "\n"})
	refs, err := ParsePushRefs(strings.NewReader(r.line("refs/heads/main", zeroID)))
	if err != nil {
		t.Fatal(err)
	}
	err = PushCheck{}.Check(context.Background(), filepath.Join(r.dir, "sub"), refs)
	wantFindings(t, err, "a.txt@", ":1: email", "sub/b.txt@", ":2: email")
}

// covers: A6
func TestFileReplacedByGitlink(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		other string
		want  []string
	}{
		"clean":     {other: "two\n"},
		"other hit": {other: email() + "\n", want: []string{"b.txt@", ":1: email"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := pushRepo(t, map[string]string{"a.txt": "one\n", "b.txt": "one\n"})
			r.write("b.txt", c.other)
			r.git("add", "b.txt")
			r.git("rm", "-q", "a.txt")
			r.git("update-index", "--add", "--cacheinfo", "160000,"+r.rev("HEAD")+",a.txt")
			r.git("commit", "-q", "-m", "link")
			err := r.push(PushCheck{}, r.line("refs/heads/main", zeroID))
			if len(c.want) > 0 {
				wantFindings(t, err, c.want...)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// What a repository tells git to show instead of its content changes nothing
// about what is checked: it is what gets pushed.
func TestGitSettingsCannotHideContent(t *testing.T) {
	t.Parallel()
	// "true" prints nothing and succeeds: content shown through it is empty.
	for name, set := range map[string]func(r *gateRepo){
		"replaced object": func(r *gateRepo) { r.git("replace", r.rev("HEAD:a.txt"), r.rev("HEAD~1:a.txt")) },
		"textconv": func(r *gateRepo) {
			r.git("config", "diff.hide.textconv", "true")
			r.write(".git/info/attributes", "*.txt diff=hide\n")
		},
		"external diff": func(r *gateRepo) { r.git("config", "diff.external", "true") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := pushRepo(t, map[string]string{"a.txt": "one\n"})
			r.commit("work", noreplyAddr, map[string]string{"a.txt": email() + "\n"})
			set(r)
			wantFindings(t, r.push(PushCheck{}, r.line("refs/heads/main", zeroID)), "a.txt@", ":1: email")
		})
	}
}
