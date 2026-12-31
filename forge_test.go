package privguard

import "testing"

// covers: A1
func TestPublicForgeSSHAddress(t *testing.T) {
	t.Parallel()
	at := func(user, host string) string { return j(user, "@", host) }
	var clean []string
	for _, host := range []string{"github.com", "gitlab.com", "bitbucket.org", "gitee.com", "codeberg.org", "GitHub.com"} {
		clean = append(clean,
			"url = "+at("git", host)+":zqowner/tool.git",
			"url = ssh://"+at("git", host)+"/zqowner/tool.git")
	}
	clean = append(clean,
		"ssh://"+at("git", "github.com")+":22/zqowner/tool.git",
		at("git", "github.com")+":20480/tool.git",
		`first\n`+at("git", "github.com")+":zqowner/tool.git",
		"clone%20"+at("git", "github.com")+":zqowner/tool.git")
	for _, line := range clean {
		if got := Scan("a.md", []byte(line)); len(got) != 0 {
			t.Errorf("%q: unexpected findings %v", line, kinds(got))
		}
		if got := Redact(line); got != line {
			t.Errorf("%q is masked: %q", line, got)
		}
	}
	for _, line := range []string{
		at("git", "zqcorp.zz") + ":zqowner/tool.git",
		at("git", "github.com.zz") + ":zqowner/tool.git",
		at("git", "zqgithub.com") + ":zqowner/tool.git",
		at("git", "host.github.com") + ":zqowner/tool.git",
		at("alice", "github.com"),
		at("zqgit", "gitlab.com"),
		`first\n` + at("zqgit", "gitlab.com"),
	} {
		if got := Scan("a.md", []byte(line)); !has(got, "email") {
			t.Errorf("%q: want email, got %v", line, kinds(got))
		}
	}
	// The account and the repository behind the address are still read.
	sc, err := New(Config{Literals: []string{"zqowner"}})
	if err != nil {
		t.Fatal(err)
	}
	line := at("git", "github.com") + ":zqowner/tool.git"
	if got := sc.Scan("a.md", []byte(line)); len(got) != 1 || got[0].Kind != KindTerm {
		t.Errorf("want the word only, got %v", kinds(got))
	}
}
