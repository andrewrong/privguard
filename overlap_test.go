package privguard

import (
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

func TestReasonKeepsOverlappingSecret(t *testing.T) {
	t.Parallel()
	cfg := Config{AllowReasons: []string{"rule-definition"}}
	line := homePath() + "/" + ghToken() + "/x # " + j("privguard:", "allow rule-definition")
	if got := scanKinds(t, cfg, line); !slices.Equal(got, []string{"abs-path"}) {
		t.Errorf("got %v, want the path, which names the whole match", got)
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

// markedLine is line with the marker of gitleaks.
func markedLine(line string) string { return line + " # " + gitleaksAllow }

// at is a URL of scheme with userinfo before host.
func at(scheme, userinfo, host string) string { return j(scheme, "://", userinfo, "@", host) }

const zqHost = "db.zqcorp." + "zz"

func TestGitleaksAllowPassesCredentialURL(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"user, password, port": at("postgres", "bot:s3cr3tvalue", zqHost+":5432") + "/x",
		"special characters":   at("redis", "bot:s3#cr?t", zqHost+":6379"),
		"token only":           at("https", ghToken(), zqHost+"/repo"),
		"token only, port":     at("https", ghToken(), zqHost+":8443"),
		"token as password":    at("redis", ":"+ghToken(), zqHost),
		"token as user":        at("https", ghToken()+":x-oauth-basic", zqHost),
		"angle brackets":       at("postgres", "bot:s3<cr>tvalue", zqHost+":5432"),
		"backtick":             at("postgres", "bot:s3\x60cretvalue", zqHost+":5432"),
		"comma in the user":    at("postgres", "bo,t:s3cr3tvalue", zqHost+":5432"),
		"digits then #":        at("postgres", "bot:12#abcdef", zqHost+":5432"),
		"digits then ?":        at("postgres", "bot:12?abcdef", zqHost+":5432"),
		"digits then a comma":  at("postgres", "bot:12,abcdef", zqHost+":5432"),
		"digits then ;":        at("postgres", "bot:12;abcdef", zqHost+":5432"),
		"digits then &":        at("postgres", "bot:12&abcdef", zqHost+":5432"),
		"digits then a quote":  at("postgres", "bot:12'abcdef", zqHost+":5432"),
	} {
		if got := scanKinds(t, Config{}, markedLine(line)); len(got) > 0 {
			t.Errorf("%s: got %v, want none", name, got)
		}
	}
}

// A host that is an IP address is refused: it is not part of the password.
func TestGitleaksAllowKeepsIPHostOfCredentialURL(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"ip host":           at("mysql", "bot:s3cr3tvalue", ip()) + "/x",
		"ip host and port":  at("mysql", "bot:s3cr3tvalue", ip()+":3306"),
		"token and ip host": at("https", ghToken(), ip()),
	} {
		if got := scanKinds(t, Config{}, markedLine(line)); !slices.Equal(got, []string{"ipv4"}) {
			t.Errorf("%s: got %v, want ipv4", name, got)
		}
	}
}

func TestGitleaksAllowKeepsIdentityBesideCredentialURL(t *testing.T) {
	t.Parallel()
	cred := at("postgres", "bot:s3cr3tvalue", zqHost+":5432")
	token := at("https", ghToken(), zqHost)
	// A URL without credentials whose query reads like a password.
	query := j("https", "://api.example.com:443?k=1&m=", email())
	tokenQuery := j("https", "://api.zqcorp.", "zz?k=", ghToken(), "&m=", email())
	for name, c := range map[string]struct {
		line string
		want []string
	}{
		"email behind":             {cred + " " + email(), []string{"email"}},
		"email behind a token":     {token + " " + email(), []string{"email"}},
		"email before":             {email() + " " + cred, []string{"email"}},
		"email in the path":        {cred + "/" + email(), []string{"email"}},
		"email in the query":       {token + "?m=" + email(), []string{"email"}},
		"email after a comma":      {cred + "," + email(), []string{"email"}},
		"host and port behind":     {cred + " " + j(zqHost, ":6000"), []string{"host-port"}},
		"host and port in a list":  {cred + "," + j(zqHost, ":6000"), []string{"host-port"}},
		"address behind":           {token + " " + ip(), []string{"ipv4"}},
		"address in the path":      {cred + "/" + ip(), []string{"ipv4"}},
		"path behind":              {cred + " " + homePath(), []string{"abs-path"}},
		"token as email name":      {ghToken() + j("@", "zqmail.", "zz"), nil},
		"token mail beside a URL":  {cred + " " + ghToken() + j("@", "zqmail.", "zz"), nil},
		"no secret in the URL":     {at("https", "alice", zqHost), []string{"email"}},
		"token in the query":       {tokenQuery, []string{"email"}},
		"query after a port":       {query + " " + j(zqHost, ":6000"), []string{"host-port"}},
		"token between pipes":      {j("https", "://", zqHost, "|", ghToken(), "|", email()), []string{"email"}},
		"token after a link":       {j("[x](https", "://", zqHost, ")", ghToken(), "=", email()), []string{"email"}},
		"token between ampersands": {j("https", "://", zqHost, "&", ghToken(), "&", email()), []string{"email"}},
		"host and port after pipes": {j("https", "://", zqHost, "|", ghToken(), "|bob", "@", "zqmail.", "zz:6000"),
			[]string{"email"}},
	} {
		if got := scanKinds(t, Config{}, markedLine(c.line)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

// A word of the list that overlaps the secret passes with it; a real value of
// the vault does not.
func TestGitleaksAllowTermInCredentialURL(t *testing.T) {
	t.Parallel()
	cfg := Config{Literals: []string{"zqalias"}}
	host := "zqalias." + zqHost
	for name, line := range map[string]string{
		"password":   at("postgres", "bot:s3cr3tvalue", host+":5432"),
		"token only": at("https", ghToken(), host),
	} {
		if got := scanKinds(t, cfg, markedLine(line)); len(got) > 0 {
			t.Errorf("%s: got %v, want none", name, got)
		}
	}
	number := j("7310", "4829", "15")
	cfg = Config{Vault: mustLoad(t, vaultDir(t, []string{number}, "zq"))}
	line := at("postgres", "bot:s3cr3tvalue", j("acct-", number, ".", zqHost, ":5432"))
	if got := scanKinds(t, cfg, markedLine(line)); !slices.Equal(got, []string{realKind}) {
		t.Errorf("vault: got %v, want %s", got, realKind)
	}
}

func TestReasonRefusesTokenAsEmailName(t *testing.T) {
	t.Parallel()
	cfg := Config{AllowReasons: []string{"rule-definition"}}
	reason := " # " + j("privguard:", "allow rule-definition")
	for name, line := range map[string]string{
		"alone":    ghToken() + j("@", "zqmail.", "zz"),
		"in a URL": at("https", ghToken(), zqHost),
	} {
		if got := scanKinds(t, cfg, line+reason); !slices.Equal(got, []string{"email"}) {
			t.Errorf("%s: got %v, want email", name, got)
		}
	}
}

// covers: A4
func TestFingerprintsExemptAsBefore(t *testing.T) {
	t.Parallel()
	inPath := homePath() + "/" + ghToken() + "/x"
	mail := ghToken() + j("@", "zqmail.", "zz")
	reason := " # " + j("privguard:", "allow rule-definition")
	cases := []struct {
		name, print, line string
		want              []string
	}{
		// A fingerprint is of what overlapping matches merge into, named by the
		// one that starts first: it exempts all of it or nothing.
		{"whole path", "abs-path:" + Fingerprint(inPath), inPath, nil},
		{"whole path, marked", "abs-path:" + Fingerprint(inPath), markedLine(inPath), nil},
		{"whole address", "email:" + Fingerprint(mail), mail, nil},
		{"whole address, registered id", "email:" + Fingerprint(mail), mail + reason, nil},
		{"token in a path", "github-pat:" + Fingerprint(ghToken()), inPath, []string{"abs-path"}},
		{"token in a path, reason", "github-pat:" + Fingerprint(ghToken()), inPath + reason, []string{"abs-path"}},
		{"token in an address, reason", "github-pat:" + Fingerprint(ghToken()), mail + reason, []string{"email"}},
	}
	for _, c := range cases {
		cfg := Config{Fingerprints: []string{c.print}, AllowReasons: []string{"rule-definition"}}
		if got := scanKinds(t, cfg, c.line); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
