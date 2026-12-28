package main

import (
	"fmt"
	"strings"
	"testing"
)

// covers: A1
func TestPrivateRepositoryNewTypeOnlyWarns(t *testing.T) {
	t.Parallel()

	t.Run("warns on stderr and passes", func(t *testing.T) {
		t.Parallel()
		repo := published(t)
		commit(t, repo, "data/sample.csv", "x\n")
		got := checkPush(t, repo, privateHome(t, repo))
		got.want(t, "private", 0)
		if got.out != "" {
			t.Errorf("stdout %q, want nothing", got.out)
		}
		if !strings.Contains(got.err, "file-type-not-allowed") || !strings.Contains(got.err, "\ndata/sample.csv\n") {
			t.Errorf("stderr does not remind of data/sample.csv:\n%s", got.err)
		}
	})

	t.Run("lists each file once, 20 at most", func(t *testing.T) {
		t.Parallel()
		repo := published(t)
		for _, body := range []string{"x\n", "y\n"} {
			for i := 1; i < 23; i++ {
				write(t, repo, fmt.Sprintf("f%02d.csv", i), body)
			}
			commit(t, repo, "f23.csv", body)
		}
		got := checkPush(t, repo, privateHome(t, repo))
		got.want(t, "many", 0, "\nf01.csv\n", "\nf20.csv\n", "and 3 more")
		if n := strings.Count(got.err, ".csv\n"); n != 20 {
			t.Errorf("%d files listed, want 20:\n%s", n, got.err)
		}
	})

	t.Run("masks names", func(t *testing.T) {
		t.Parallel()
		repo := published(t)
		commit(t, repo, word+".csv", "x\n")
		// The name itself is still a finding; want fails when it is repeated.
		got := checkPush(t, repo, privateHome(t, repo))
		got.want(t, "word in name", 1, "path-owner-literal", "\n[redacted:owner-literal].csv\n")
	})
}

func TestPublicRepositoryNewTypeIsRefused(t *testing.T) {
	t.Parallel()
	for name, visibility := range map[string]string{"unregistered": "", "public": "public"} {
		repo := published(t)
		commit(t, repo, "data.csv", "x\n")
		config := "version = 1\n"
		if visibility != "" {
			config = registered(repo, visibility, "")
		}
		got := checkPush(t, repo, newHome(t, config, word+"\n"))
		got.want(t, name, 1, "data.csv@", "file-type-not-allowed [P3]")
	}
}

func TestPrivateRepositoryKeepsOtherFileRules(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ file, body, finding string }{
		"forbidden type": {"k.pem", "x\n", "forbidden-file [P3]"},
		"env file":       {".env", "x\n", "forbidden-file [P3]"},
		"binary":         {"a.csv", "x\x00y", "binary [P3]"},
		"too large":      {"a.csv", strings.Repeat("x\n", 600_000), "too-large [P3]"},
		"rule":           {"a.csv", "to," + email + "\n", "email [P2]"},
		"word":           {"a.csv", "name," + word + "\n", "owner-literal [P2]"},
		"fingerprint":    {"a.csv", "paid = " + totalAgain + "\n", "real-data [P2]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := published(t)
			commit(t, repo, c.file, c.body)
			got := checkPush(t, repo, vaultHome(t, registered(repo, "private", "")))
			got.want(t, name, 1, c.file+"@", c.finding)
			got.tellsNothing(t, name)
		})
	}

	t.Run("identity", func(t *testing.T) {
		t.Parallel()
		repo := published(t)
		write(t, repo, "a.csv", "x\n")
		git(t, repo, "add", "-A")
		git(t, repo, "commit", "-q", "-m", "work", "--author", "a <"+email+">")
		checkPush(t, repo, privateHome(t, repo)).want(t, "identity", 1, "author-email [P4]")
	})
}
