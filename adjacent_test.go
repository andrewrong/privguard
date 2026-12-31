package privguard

import (
	"slices"
	"strings"
	"testing"
)

// privateIPs is how often an ipv4 hit is reported in line.
func privateIPs(t *testing.T, line string) int {
	t.Helper()
	n := 0
	for _, kind := range scanKinds(t, Config{NoMarkers: true}, line) {
		if kind == "ipv4" {
			n++
		}
	}
	return n
}

// covers: A1
func TestAdjacentPrivateIPv4Reported(t *testing.T) {
	t.Parallel()
	loop, doc := "127.0.0.1", "192.0.2.10"
	lines := map[string]string{
		"three allowed in a row": loop + " " + doc + " " + loop + " " + ip(),
		"NO_PROXY list":          "NO_PROXY=localhost," + loop + "," + ip(),
		"hosts file":             loop + "\t" + ip() + "\tbuild-box",
		"documentation address":  doc + "," + ip(),
	}
	for name, sep := range map[string]string{
		"space": " ", "comma": ",", "semicolon": ";", "slash": "/", "hyphen": "-",
		"tab": "\t", "pipe": "|", "equals": "=", "quote": `"`,
	} {
		lines[name] = loop + sep + ip()
	}
	for name, line := range lines {
		if n := privateIPs(t, line); n != 1 {
			t.Errorf("%s: %d ipv4 hit(s), want 1", name, n)
		}
	}
	// A network written after an allowed address is still no address.
	if got := scanKinds(t, Config{NoMarkers: true}, loop+" "+j("10.0.", "0.0/8")); !slices.Equal(got, nil) {
		t.Errorf("network: got %v, want none", got)
	}
}

// covers: A2
func TestPrivateIPv4AfterPortColonReported(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"address as the port":     "127.0.0.1:" + ip(),
		"port, then an address":   "127.0.0.1:8080:" + ip(),
		"documentation and colon": "192.0.2.10:" + ip(),
	} {
		if n := privateIPs(t, line); n != 1 {
			t.Errorf("%s: %d ipv4 hit(s), want 1", name, n)
		}
	}
	// Neither of two private addresses may hide the other.
	if n := privateIPs(t, ip()+":"+otherIP()); n != 2 {
		t.Errorf("two private addresses: %d ipv4 hit(s), want 2", n)
	}
}

// covers: A3
func TestPhoneAfterRejectedCandidateReported(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"three digits and a space":  j("150", " ") + mobile(),
		"three digits and a hyphen": j("150", "-") + mobile(),
		"two such numbers":          j("150", " ", "137", " ") + mobile(),
		"groups":                    j("150", " ") + mobile(" "),
		"after an escape":           j(`\n150`, " ") + mobile(),
	} {
		if phoneHits(t, line) != 1 {
			t.Errorf("%s: %d phone hit(s), want 1", name, phoneHits(t, line))
		}
	}
}

// azureSecret is a made-up client secret of the gitleaks rule
// azure-ad-client-secret; tail tells two apart.
func azureSecret(tail string) string {
	return j("zq7", "8", "Q~", "Rk2Vx9Tb4Ln8Wc3Hp6Zd1Fs5Jg0Yv7A", tail)
}

// covers: A4
func TestRedactMasksAdjacentValues(t *testing.T) {
	t.Parallel()
	for name, pair := range map[string]struct{ first, sep, second string }{
		"addresses":      {ip(), " ", otherIP()},
		"address: colon": {ip(), ":", otherIP()},
		"phone numbers":  {mobile(), ",", mobile()},
		"client secrets": {azureSecret("e2"), " ", azureSecret("u9")},
		"secrets, comma": {azureSecret("e2"), ",", azureSecret("u9")},
	} {
		got := Redact(pair.first + pair.sep + pair.second)
		if strings.Contains(got, pair.first) || strings.Contains(got, pair.second) {
			t.Errorf("%s: a value is left: %d marker(s)", name, strings.Count(got, "[redacted:"))
		}
	}
}

// covers: A5
func TestAdjacentGitleaksMatchReported(t *testing.T) {
	t.Parallel()
	const kind = "azure-ad-client-secret"
	first, second := azureSecret("e2"), azureSecret("u9")
	// A value of one character has too little entropy for the rule to count it.
	dull := j("aaa", "1", "Q~", strings.Repeat("a", 32))
	print := Config{Fingerprints: []string{kind + ":" + Fingerprint(first)}}
	for name, c := range map[string]struct {
		cfg  Config
		line string
		want []string
	}{
		"both":                     {Config{}, first + " " + second, []string{kind, kind}},
		"first fingerprinted":      {print, first + " " + second, []string{kind}},
		"first excused by entropy": {Config{}, dull + " " + second, []string{kind}},
		"three":                    {print, first + "," + first + "," + second, []string{kind}},
	} {
		if got := scanKinds(t, c.cfg, c.line); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

// Existing behaviour: values that run into each other are not cut apart.
func TestNoMatchFromMiddleOfValue(t *testing.T) {
	t.Parallel()
	// A rule that consumes a letter behind its value, which the next one
	// follows with nothing in between.
	cfg := Config{ExtraPatterns: []string{`(?:^|,)(zq\d\d)z?`}}
	if got := scanKinds(t, cfg, "zq11zq22zq33"); !slices.Equal(got, []string{"project-pattern"}) {
		t.Errorf("project rule: got %v, want one hit", got)
	}
	for name, line := range map[string]string{
		"digits before a number":   "150" + mobile(),
		"number before digits":     j("150", " ") + mobile() + "9",
		"port running into digits": "127.0.0.1:10" + ip(),
		"address in an address":    "127.0.0.1" + ip(),
		"two secrets together":     azureSecret("e2") + azureSecret("u9"),
	} {
		if got := scanKinds(t, Config{}, line); len(got) > 0 {
			t.Errorf("%s: got %v, want none", name, got)
		}
	}
}

// Existing behaviour: gitleaks:allow passes no local path, whatever secret it
// is merged with.
func TestGitleaksAllowNeverPassesPathInSecret(t *testing.T) {
	t.Parallel()
	password := func(value string) string { return j("pass", `word = "`, value, `"`) }
	for name, c := range map[string]struct {
		line string
		want []string
	}{
		"private key header behind the path": {homePath() + pem(), []string{"abs-path"}},
		"path as the password":               {password(homePath()), []string{"abs-path"}},
		"two paths in one password":          {password(homePath() + ")" + homePath()), []string{"abs-path", "abs-path"}},
	} {
		if got := scanKinds(t, Config{}, markedLine(c.line)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}
