package main

import (
	"strings"
	"testing"
)

// covers: A4
func TestReviewIgnoresModulePathInContent(t *testing.T) {
	t.Parallel()
	m := newModel(t)
	git(t, m.repo, "remote", "add", "origin", "https://example.com/zqacct/zqtool.git")
	write(t, m.repo, "go.mod", "module example.com/zqother/zqtool\n")
	write(t, m.repo, "b.go", "import \"example.com/zqother/zqtool/pkg\"\nimport \"example.com/zqacct/zqtool/pkg\"\n")
	m.commitAll()
	m.review().want(t, "review", 0)
	for _, line := range []string{
		"\n1: module example.com/zqother/zqtool\n",
		"\n1: import \"example.com/zqother/zqtool/pkg\"\n",
		"\n2: import \"example.com/owner/zqtool/pkg\"\n",
	} {
		if !strings.Contains(m.material(1), line) {
			t.Errorf("the material lacks %q:\n%s", line, m.material(1))
		}
	}
}

// covers: A3
func TestReviewOwnAddressFromOrigin(t *testing.T) {
	t.Parallel()
	user := "git" + "@"
	const replaced = "1: example.com/owner/zqtool and example.com:owner/zqtool"
	const kept = "1: example.com/zqacct/zqtool and example.com:zqacct/zqtool"
	for name, c := range map[string]struct{ origin, want string }{
		"https":                {"https://example.com/zqacct/zqtool.git", replaced},
		"https with a slash":   {"https://example.com/zqacct/zqtool/", replaced},
		"https with a user":    {"https://bot@example.com/zqacct/zqtool", replaced},
		"ssh":                  {"ssh://" + user + "example.com/zqacct/zqtool.git", replaced},
		"ssh with a port":      {"ssh://" + user + "example.com:2222/zqacct/zqtool", replaced},
		"git@":                 {user + "example.com:zqacct/zqtool.git", replaced},
		"git@ with slashes":    {user + "example.com:zqacct/zqtool.git/", replaced},
		"rewritten elsewhere":  {"https://example.com/zqacct/zqtool", replaced},
		"no origin":            {"", kept},
		"a path":               {"/srv/example.com/zqacct/zqtool.git", kept},
		"a relative path":      {"../zqacct/zqtool", kept},
		"a file address":       {"file://example.com/zqacct/zqtool", kept},
		"two parts":            {"https://example.com/zqacct", kept},
		"four parts":           {"https://example.com/group/zqacct/zqtool", kept},
		"four parts with git@": {user + "example.com:group/zqacct/zqtool", kept},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newModel(t)
			if c.origin != "" {
				git(t, m.repo, "remote", "add", "origin", c.origin)
			}
			if name == "rewritten elsewhere" {
				git(t, m.repo, "config", "url.https://example.org/mirror/.insteadOf", "https://example.com/")
			}
			commit(t, m.repo, "b.txt", "example.com/zqacct/zqtool and example.com:zqacct/zqtool\n")
			m.review().want(t, name, 0)
			if !strings.Contains(m.material(1), "\n"+c.want+"\n") {
				t.Errorf("the material lacks %q:\n%s", c.want, m.material(1))
			}
			if done, _ := m.position(); done != m.head() {
				t.Errorf("position %s, HEAD is %s", done, m.head())
			}
		})
	}
}
