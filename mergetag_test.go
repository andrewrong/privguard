package privguard

import (
	"slices"
	"testing"
)

const githubNoreply = "@users.noreply.github.com"

// mergeOf is the mergetag header of a merged tag that the address signed.
func mergeOf(address string) string {
	lines := []string{"object " + madeUpID, "type commit", "tag v1", identityLine("tagger", "t", address), "", "v1"}
	return asHeader("mergetag", append(lines, signatureBlock("PGP SIGNATURE")...))
}

// covers: A1
func TestMergetagAccountNotReported(t *testing.T) {
	t.Parallel()
	account := "zq" + "alias"
	sc := mustScanner(t, Config{Literals: []string{account}})
	for name, address := range map[string]string{
		"the account":    account + githubNoreply,
		"with a number":  "12345+" + account + githubNoreply,
		"an app account": "12345+" + account + "[bot]" + githubNoreply,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// An octopus merge has a mergetag for each tag.
			raw := commitText([]string{mergeOf(address), mergeOf(address)}, "merge v1\n")
			if found := judgeCommit(t, sc, raw); len(found) > 0 {
				t.Errorf("found %v", found)
			}
		})
	}
	t.Run("in a repository", func(t *testing.T) {
		t.Parallel()
		r := pushRepo(t, map[string]string{"a.txt": "one\n"})
		r.rawCommit([]string{mergeOf(account + githubNoreply)}, "merge v1\n")
		for check, found := range r.bothChecks(account) {
			if len(found) > 0 {
				t.Errorf("%s: found %v", check, found)
			}
		}
	})
	// The rest of a mergetag is read as before.
	t.Run("the word elsewhere", func(t *testing.T) {
		t.Parallel()
		for name, header := range map[string]string{
			"in the message":      mergeOf(noreplyAddr) + "\n by " + account,
			"behind the address":  asHeader("mergetag", []string{"object " + madeUpID, identityLine("tagger", "t", noreplyAddr) + " " + account}),
			"a second tagger":     asHeader("mergetag", []string{"object " + madeUpID, identityLine("tagger", "t", noreplyAddr), identityLine("tagger", "t", account+githubNoreply)}),
			"a tagger in message": asHeader("mergetag", []string{"object " + madeUpID, "", identityLine("tagger", "t", account+githubNoreply)}),
		} {
			if found := judgeCommit(t, sc, commitText([]string{header}, "merge v1\n")); !has(found, "owner-literal") && !has(found, "name-owner-literal") {
				t.Errorf("%s: want the word, got %v", name, found)
			}
		}
	})
}

// covers: A2
func TestMergetagNoreplySecretReported(t *testing.T) {
	t.Parallel()
	sc := mustScanner(t, Config{Vault: wordFinder("990" + "000321")})
	for name, c := range map[string]struct{ address, want string }{
		"a token":                    {ghToken() + "@users.noreply.example", "name-github-pat"},
		"a token in the GitHub form": {"12345+" + ghToken() + githubNoreply, "name-github-pat"},
		"a token in the domain":      {"noreply@" + ghToken() + ".zz", "name-github-pat"},
		"a real value":               {"990" + "000321+zqbot" + githubNoreply, "name-real-data"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found := judgeCommit(t, sc, commitText([]string{mergeOf(c.address)}, "merge v1\n"))
			if got := kinds(found); !slices.Equal(got, []string{c.want}) {
				t.Errorf("findings %q, want %q", got, c.want)
			}
		})
	}
}
