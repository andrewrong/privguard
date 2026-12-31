package privguard

import (
	"slices"
	"strings"
	"testing"
)

// otherIP is a second private address, apart from ip().
func otherIP() string { return j("10.", "50.", "60.", "70") }

// credentialURL is a URL that carries credentials, or a token as them.
type credentialURL struct{ name, url string }

func credentialURLs() []credentialURL {
	const host = "db.zqcorp." + "zz"
	return []credentialURL{
		{"user and password", j("https", "://bot:", "s3cr3tvalue", "@", host)},
		{"with a port", j("postgres", "://bot:", "s3cr3tvalue", "@", host, ":5432")},
		{"IP host", j("mysql", "://bot:", "s3cr3tvalue", "@", ip())},
		{"token as user", j("https", "://", ghToken(), "@", host)},
		{"token as password", j("redis", "://:", ghToken(), "@", host)},
	}
}

// besideCredentialURL are the lines that put a private address outside a URL
// with credentials.
func besideCredentialURL() map[string]string {
	out := map[string]string{}
	for _, u := range credentialURLs() {
		for _, sep := range []string{" ", ",", "/"} {
			out[u.name+" then "+sep+"address"] = u.url + sep + otherIP()
		}
	}
	out["address after the host name"] = j("https", "://bot:", "s3cr3tvalue", "@", "db.zqcorp.", "zz-", otherIP())
	out["JSON without credentials"] = j(`{"u":"https`, `://api.zqcorp.`, `zz:443","to":"ops`, "@", otherIP(), `"}`)
	return out
}

// covers: A3
func TestGitleaksAllowKeepsAddressAfterCredentialURL(t *testing.T) {
	t.Parallel()
	for name, line := range besideCredentialURL() {
		want := []string{"ipv4"}
		if strings.HasPrefix(name, "IP host then ") {
			want = []string{"ipv4", "ipv4"} // the host and the one after it
		}
		if got := scanKinds(t, Config{}, markedLine(line)); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

// markedRow is a line with its marker, in a push to a public or a private
// repository, and the kinds that are refused in it.
type markedRow struct {
	name, line, marker string
	public             bool
	want               string // kinds, separated by spaces; "" passes
}

// The markers of the rows.
func rowMarkers() map[string]string {
	return map[string]string{
		"none":         "",
		"gitleaks":     " # " + gitleaksAllow,
		"reason":       " # " + j("privguard:", "allow rule-definition"),
		"unregistered": " # " + j("privguard:", "allow nobody"),
		"both":         " # " + gitleaksAllow + " " + j("privguard:", "allow rule-definition"),
	}
}

// urlRows are every URL with credentials, on its own and followed by another
// identity value, under gitleaks:allow in a private repository.
func urlRows() []markedRow {
	// A URL with an IP host is refused for the host itself.
	want := map[string][]string{
		//                    alone  address  email        host and port
		"user and password": {"", "ipv4", "email", "host-port"},
		"with a port":       {"", "ipv4", "email", "host-port"},
		"IP host":           {"ipv4", "ipv4 ipv4", "ipv4 email", "ipv4 host-port"},
		"token as user":     {"", "ipv4", "email", "host-port"},
		"token as password": {"", "ipv4", "email", "host-port"},
	}
	tails := []string{otherIP(), j("bob", "@", "zqmail.", "zz"), j("api.zqcorp.", "zz:6000")}
	var out []markedRow
	for _, u := range credentialURLs() {
		out = append(out, markedRow{name: u.name, line: u.url, marker: "gitleaks", want: want[u.name][0]})
		for i, tail := range tails {
			for _, sep := range []string{" ", ",", "/"} {
				out = append(out, markedRow{name: u.name + " then " + sep + tail, line: u.url + sep + tail,
					marker: "gitleaks", want: want[u.name][i+1]})
			}
		}
	}
	return out
}

// otherRows are the rows that are not made from urlRows.
func otherRows() []markedRow {
	const host = "db.zqcorp." + "zz"
	beside := besideCredentialURL()
	urls := credentialURLs()
	word := j("https", "://bot:", "s3cr3tvalue", "@", "zqalias.", host)
	asPassword := j("https", "://bot:", "zqalias", "@", host)
	mail := ghToken() + j("@", "zqmail.", "zz")
	inPath := homePath() + "/" + ghToken() + "/x"
	return []markedRow{
		{name: "address after the host name", line: beside["address after the host name"], marker: "gitleaks", want: "ipv4"},
		{name: "JSON without credentials", line: beside["JSON without credentials"], marker: "gitleaks", want: "ipv4"},
		{name: "word in the host", line: word, marker: "gitleaks"},
		{name: "word as the password", line: asPassword, marker: "gitleaks"},
		{name: "word in the host, public", line: word, marker: "gitleaks", public: true, want: "url-credentials"},
		{name: "word as the password, public", line: asPassword, marker: "gitleaks", public: true, want: "url-credentials"},
		{name: "address as the password", line: j("https", "://bot:", ip(), "@", host), marker: "gitleaks"},
		{name: "password, public", line: urls[0].url, marker: "gitleaks", public: true, want: "url-credentials"},
		{name: "IP host, public", line: urls[2].url, marker: "gitleaks", public: true, want: "url-credentials ipv4"},
		{name: "token as user, public", line: urls[3].url, marker: "gitleaks", public: true, want: "email"},
		{name: "password, no marker", line: urls[0].url, marker: "none", want: "url-credentials"},
		{name: "password, registered id", line: urls[0].url, marker: "reason", want: "url-credentials"},
		{name: "token in a path", line: inPath, marker: "gitleaks", want: "abs-path"},
		{name: "token in a path, unregistered id", line: inPath, marker: "unregistered", want: "abs-path"},
		{name: "token in a path, both", line: inPath, marker: "both"},
		{name: "token in a path, registered id", line: inPath, marker: "reason", want: "abs-path"},
		{name: "token in a path, no marker", line: inPath, marker: "none", want: "abs-path"},
		{name: "token in a path, public", line: inPath, marker: "gitleaks", public: true, want: "abs-path"},
		{name: "path without a token", line: homePath(), marker: "gitleaks", want: "abs-path"},
		{name: "token at a domain", line: mail, marker: "gitleaks"},
		{name: "token at a domain, registered id", line: mail, marker: "reason", want: "email"},
	}
}

func checkRows(t *testing.T, rows []markedRow) {
	t.Helper()
	sc, err := New(Config{Literals: []string{"zqalias"}, AllowReasons: []string{"rule-definition"}})
	if err != nil {
		t.Fatal(err)
	}
	markers := rowMarkers()
	for _, r := range rows {
		scan := sc
		if r.public {
			scan = sc.Strict()
		}
		got := strings.Join(kinds(scan.Scan("x.md", []byte(r.line+markers[r.marker]))), " ")
		if got != r.want {
			t.Errorf("%s: got %q, want %q", r.name, got, r.want)
		}
	}
}

// The results are those of commit 68d7d0e, but for the local path under
// gitleaks:allow.
//
// covers: A2
func TestMarkerTableMatchesEarlierRules(t *testing.T) {
	t.Parallel()
	checkRows(t, append(urlRows(), otherRows()...))
}
