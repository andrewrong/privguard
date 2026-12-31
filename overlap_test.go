package privguard

import (
	"maps"
	"slices"
	"testing"
)

// urlWith is a URL carrying password for a host that is not reserved.
func urlWith(password string) string {
	return j("https", "://bot:", password, "@", "db.zqcorp.", "zz/x")
}

// scanKinds are the kinds cfg reports in line.
func scanKinds(t *testing.T, cfg Config, line string) []string {
	t.Helper()
	sc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return kinds(sc.Scan("x.md", []byte(line)))
}

// covers: A1
func TestGitleaksAllowKeepsOverlappingIdentity(t *testing.T) {
	t.Parallel()
	words := Config{Literals: []string{"zqalias"}}
	for name, c := range map[string]struct{ line, want string }{
		"token in a path":       {homePath() + "/" + ghToken() + "/x", "abs-path"},
		"token in an address":   {ghToken() + j("@", "zqmail.", "zz"), "email"},
		"word as a password":    {urlWith("zqalias"), "owner-literal"},
		"address as a password": {urlWith(ip()), "ipv4"},
	} {
		if got := scanKinds(t, words, c.line+" // "+gitleaksAllow); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: got %v, want %s", name, got, c.want)
		}
	}
	r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("marked", noreplyAddr, map[string]string{"b.txt": homePath() + "/" + ghToken() + " # " + gitleaksAllow + "\n"})
	found := refusal(t, r.check("")).Findings
	if got := kinds(found); !slices.Equal(got, []string{"abs-path"}) {
		t.Errorf("push: got %v, want abs-path", got)
	}
}

// covers: A1
func TestGitleaksAllowKeepsOverlappingIdentityUnderFingerprint(t *testing.T) {
	t.Parallel()
	cfg := Config{Fingerprints: []string{"github-pat:" + Fingerprint(ghToken())}}
	if got := scanKinds(t, cfg, homePath()+"/"+ghToken()+"/x"); !slices.Equal(got, []string{"abs-path"}) {
		t.Errorf("got %v, want abs-path", got)
	}
}

func TestGitleaksAllowStillPassesPlainSecret(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"token":             "key: " + ghToken(),
		"private key":       pem(),
		"url password":      urlWith("s3cr3tvalue"),
		"token as password": urlWith(ghToken()),
	} {
		if got := scanKinds(t, Config{}, line+" # "+gitleaksAllow); len(got) > 0 {
			t.Errorf("%s: got %v, want none", name, got)
		}
	}
	// A fingerprint of a URL password covers the host it stands before.
	print := Config{Fingerprints: []string{"url-credentials:" + Fingerprint(j("s3cr3tvalue", "@", "db.zqcorp.", "zz"))}}
	if got := scanKinds(t, print, urlWith("s3cr3tvalue")); len(got) > 0 {
		t.Errorf("fingerprint: got %v, want none", got)
	}
}

// covers: A3
func TestReasonKeepsOverlappingSecret(t *testing.T) {
	t.Parallel()
	cfg := Config{AllowReasons: []string{"rule-definition"}}
	line := homePath() + "/" + ghToken() + "/x # " + j("privguard:", "allow rule-definition")
	if got := scanKinds(t, cfg, line); !slices.Equal(got, []string{"github-pat"}) {
		t.Errorf("got %v, want the token", got)
	}
}

func TestOverlapWithoutMarkerUnchanged(t *testing.T) {
	t.Parallel()
	cfg := Config{Literals: []string{"zqalias"}, AllowReasons: []string{"rule-definition"}}
	for name, c := range map[string]struct{ line, want string }{
		"token in a path":     {homePath() + "/" + ghToken() + "/x", "abs-path"},
		"token in an address": {ghToken() + j("@", "zqmail.", "zz"), "email"},
		"word as a password":  {urlWith("zqalias"), "url-credentials"},
		"unregistered reason": {homePath() + "/" + ghToken() + " " + j("privguard:", "allow nobody"), "abs-path"},
	} {
		if got := scanKinds(t, cfg, c.line); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: got %v, want %s", name, got, c.want)
		}
	}
}

// covers: A1
func TestGitleaksAllowKeepsOverlappingIdentityInJudge(t *testing.T) {
	t.Parallel()
	sc, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	sc.each = true // as Judge reads, which compare uses
	got := map[string]bool{}
	for _, f := range sc.ScanText("x.md", homePath()+"/"+ghToken()+"/x # "+gitleaksAllow) {
		got[f.Kind] = f.allowed
	}
	if want := map[string]bool{"abs-path": false, "github-pat": true}; !maps.Equal(got, want) {
		t.Errorf("allowed by kind: got %v, want %v", got, want)
	}
}
