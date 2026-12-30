package review

import "testing"

// Not parallel: no other test may start git while the starts are counted.
// The bound is none at all; whoever raises it says why here.
func TestTemplateRepositoryNeedsNoGit(t *testing.T) {
	// covers: A1
	newRepo(t)
	before := repos.Starts()
	newRepo(t)
	if n := repos.Starts() - before; n != 0 {
		t.Errorf("a repository from the template starts git %d times, want 0", n)
	}
}

// emptyState is what there is to see of a repository without a commit.
func emptyState(r repo) string {
	r.t.Helper()
	return r.git("symbolic-ref", "HEAD") + "\n" + r.git("config", "--local", "--list") + "\n" +
		r.git("status", "--porcelain", "--ignored", "--untracked-files=all") + "\n" + r.git("count-objects", "-v")
}

func TestTemplateRepositoryMatchesFreshOne(t *testing.T) {
	// covers: A1
	t.Parallel()
	fresh := repo{t: t, dir: t.TempDir()}
	fresh.git("init", "-q", "-b", "main")
	taken := newRepo(t)
	if got, want := emptyState(taken), emptyState(fresh); got != want {
		t.Errorf("newRepo:\n%s\nwant, as built from scratch:\n%s", got, want)
	}
	// Both take the same commit: the dates of this package are fixed.
	want := fresh.commit("work", "a.txt", "one\n")
	if got := taken.commit("work", "a.txt", "one\n"); got != want {
		t.Errorf("commit %s, want %s", got, want)
	}
	taken.git("fsck", "--strict", "--no-progress")
	same(t, "refs", []string{refs(taken)}, []string{refs(fresh)})
}

func refs(r repo) string {
	r.t.Helper()
	return r.git("for-each-ref", "--format=%(refname) %(objectname)")
}

func TestTemplateRepositoriesAreIndependent(t *testing.T) {
	// covers: A2
	t.Parallel()
	changed, other := newRepo(t), newRepo(t)
	before := emptyState(other)
	changed.commit("work", "a.txt", "one\n")
	changed.git("config", "core.abbrev", "12")
	if after := emptyState(other); after != before {
		t.Errorf("changing one repository changed another:\n%s\nwas:\n%s", after, before)
	}
}
