package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// covers: A1
func TestCompareReportsChangedCommands(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	review := func(command string) string { return "[review]\ncommand = [" + command + "]\n" }
	source := func(command string) string {
		return "[[vault]]\nname = \"ledger\"\ncommand = [" + command + "]\n"
	}
	home := func(more string) string {
		h := newHome(t, registered(repo, "public", "")+more, word+"\n")
		refreshEmpty(t, h)
		return h
	}
	const (
		reviewSaid = "loosened: the command of [review] changed: cannot tell whether that is weaker"
		sourceSaid = "loosened: the command of 1 [[vault]](s) changed: cannot tell whether that is weaker"
	)
	asked, exported := `"zqask", "--zqstrict"`, `"zqexport", "zqall"`
	for name, c := range map[string]struct{ old, new, want string }{
		"another review program": {review(asked), review(`"zqtrue"`), reviewSaid},
		"a review argument less": {review(asked), review(`"zqask"`), reviewSaid},
		"another source program": {source(exported), source(`"zqtrue"`), sourceSaid},
		"a source argument more": {source(exported), source(exported + `, "zqone"`), sourceSaid},
		"the same commands":      {review(asked) + source(exported), review(asked) + source(exported), ""},
	} {
		r := compareHomes(t, home(c.old), home(c.new), repo)
		if c.want == "" {
			r.want(t, name, 0)
		} else {
			r.want(t, name, 1, c.want)
		}
		if strings.Contains(r.out+r.err, "zq") {
			t.Errorf("%s: the output repeats a command:\n%s%s", name, r.out, r.err)
		}
	}
}

// limitsHome is a config directory with a public repository, a vault and the
// given lines of [[vault]], [review] and [doctor].
func limitsHome(t *testing.T, repo, source, review, doctor string) string {
	t.Helper()
	h := newHome(t, registered(repo, "public", "")+
		"[[vault]]\nname = \"ledger\"\ncommand = [\"export-values\"]\n"+source+
		"[review]\n"+review+"[doctor]\n"+doctor, word+"\n")
	refreshEmpty(t, h)
	return h
}

// covers: A2
func TestCompareReportsLooserLimits(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	base := t.TempDir()
	one, two := filepath.Join(base, "zqone"), filepath.Join(base, "zqtwo")
	list := func(key string, paths ...string) string {
		return key + " = ['" + strings.Join(paths, "', '") + "']\n"
	}
	type lines struct{ source, review, doctor string }
	for name, c := range map[string]struct {
		old, new lines
		want     string
	}{
		"fewer calls than the default": {lines{}, lines{review: "max_calls = 9\n"}, "[review] max_calls is lower: 10, now 9"},
		"fewer calls": {lines{review: "max_calls = 30\n"}, lines{review: "max_calls = 20\n"},
			"[review] max_calls is lower: 30, now 20"},
		"older than the default": {lines{}, lines{source: "max_age_days = 31\n"}, "max_age_days of 1 [[vault]](s) is higher"},
		"older":                  {lines{source: "max_age_days = 1\n"}, lines{}, "max_age_days of 1 [[vault]](s) is higher"},
		"a directory excluded":   {lines{}, lines{doctor: list("exclude", one)}, "[doctor] exclude has 1 new entry(s)"},
		"another excluded": {lines{doctor: list("exclude", one)}, lines{doctor: list("exclude", two)},
			"[doctor] exclude has 1 new entry(s)"},
		"a root less": {lines{doctor: list("roots", one, two)}, lines{doctor: list("roots", one)},
			"[doctor] roots has 1 entry(s) fewer"},
		"no roots": {lines{doctor: list("roots", one, two)}, lines{}, "[doctor] roots has 2 entry(s) fewer"},
	} {
		r := compareHomes(t, limitsHome(t, repo, c.old.source, c.old.review, c.old.doctor),
			limitsHome(t, repo, c.new.source, c.new.review, c.new.doctor), repo)
		r.want(t, name, 1, "loosened: ", c.want)
		if strings.Contains(r.out, "zq") || strings.Contains(r.out, "ledger") {
			t.Errorf("%s: the output repeats a path or a name:\n%s", name, r.out)
		}
	}
}

func TestCompareIgnoresEqualOrStricterLimits(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	base := t.TempDir()
	one, two := filepath.Join(base, "zqone"), filepath.Join(base, "zqtwo")
	both := "roots = ['" + one + "', '" + two + "']\nexclude = ['" + one + "', '" + two + "']\n"
	type lines struct{ source, review, doctor string }
	for name, c := range map[string]struct{ old, new lines }{
		"the defaults written out": {lines{},
			lines{"max_age_days = 30\n", "max_calls = 10\n", "roots = []\nexclude = []\n"}},
		"the defaults left out": {lines{"max_age_days = 30\n", "max_calls = 10\n", "roots = []\nexclude = []\n"},
			lines{}},
		"stricter": {lines{"", "", "roots = ['" + one + "']\nexclude = ['" + one + "', '" + two + "']\n"},
			lines{"max_age_days = 7\n", "max_calls = 11\n", "roots = ['" + one + "', '" + two + "']\nexclude = ['" + one + "']\n"}},
		"written another way": {lines{doctor: both},
			lines{doctor: "roots = ['" + two + "/', '" + one + "', '" + one + "']\nexclude = ['" + two + "', '" + one + "/']\n"}},
		"what is not compared": {lines{review: "timeout_seconds = 9\nmax_prompt_bytes = 9000\ncontext_lines = 9\n"},
			lines{review: "timeout_seconds = 1\nmax_prompt_bytes = 1000\ncontext_lines = 0\n"}},
	} {
		r := compareHomes(t, limitsHome(t, repo, c.old.source, c.old.review, c.old.doctor),
			limitsHome(t, repo, c.new.source, c.new.review, c.new.doctor), repo)
		r.want(t, name, 0)
		if r.out != "" {
			t.Errorf("%s: printed %q", name, r.out)
		}
	}
}

// covers: A4
func TestCompareNumericTermSpelling(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	// Assembled: an obviously made-up number.
	first, last := "9000", "0000"
	home := func(number string) string { return newHome(t, "version = 1\n", word+"\n"+number+"\n") }
	old := home(first + " " + last + ".50")
	const said = "loosened: the global words list has 1 word(s) fewer"
	for name, number := range map[string]string{
		"a hyphen":       first + "-" + last + ".50",
		"no separator":   first + last + ".50",
		"a comma":        first + "," + last + ".50",
		"a country code": "+86 " + first + last + ".50",
	} {
		compareHomes(t, old, home(number), repo).want(t, name, 0)
	}
	for name, number := range map[string]string{
		"another digit":    first + " 0001.50",
		"another fraction": first + " " + last + ".51",
		"no fraction":      first + " " + last,
	} {
		compareHomes(t, old, home(number), repo).want(t, name, 1, said)
	}
	// Too short to be taken as a number: matched as written.
	compareHomes(t, home("9 00"), home("9-00"), repo).want(t, "a short one", 1, said)
}

// covers: A5
func TestCompareRefusesBlankWhy(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	private := newHome(t, registered(repo, "private", ""), word+"\n")
	files := t.TempDir()
	for name, why := range map[string]string{"empty": `""`, "spaces": `"  "`, "a tab and a newline": `"\t\n"`} {
		write(t, files, "blank.yaml", "reasons:\n  - id: sample\n    why: "+why+"\n")
		for _, flag := range []string{"--old-allow", "--allow"} {
			compareHomes(t, private, private, flag, filepath.Join(files, "blank.yaml"), repo).
				want(t, name+" at "+flag, 2, "the file of "+flag)
		}
	}
}

func TestCompareRemovedRequireTermsEntry(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	old := newHome(t, registered(repo, "private", requireTerms), word+"\n")
	write(t, old, "words/demo.txt", word+"\n")
	compareHomes(t, old, newHome(t, "version = 1\n", word+"\n"), repo).
		want(t, "the entry is gone", 1, "repo 1 ("+filepath.Base(repo)+"): loosened: [[repo]] require_terms is turned off")
}

func TestRequireTermsPathInsideGitDir(t *testing.T) {
	t.Parallel()
	repo := repoAt(t, "work")
	for name, path := range map[string]string{
		"the git directory": filepath.Join(repo, ".git"),
		"a directory in it": filepath.Join(repo, ".git", "refs"),
	} {
		env := map[string]string{homeEnv: deadEntry(t, path, "")}
		// The entry is dead: it is warned of, and is not that of the repository.
		invoke(t, repo, "hello\n", env, "check-text").want(t, name, 0, deadWarning)
		invoke(t, repo, "", env, "scan", repo).want(t, name+": scan", 0,
			"no project words list (the repository is not registered)")
	}
}
