package privguard

import (
	"strings"
	"testing"
)

// plainValue is a password-shaped value, assembled so that no tracked line
// holds an assignment of it.
func plainValue() string { return j("Zq7wVx", "3nRk9t") }

// A password-class key of a configuration file with a real value that is not
// quoted is refused.
//
// covers: A1
func TestUnquotedPasswordInConfig(t *testing.T) {
	t.Parallel()
	v := plainValue()
	lettersOnly := j("qhzkw", "mbrtv")
	lines := map[string][]string{
		"app.env":      {"DB_PASSWORD=" + v, "export DB_PASSWD=" + v, "# DB_PASS=" + v, "API_TOKEN=" + v, "apiKey=" + v},
		".env.example": {"PASSWORD=" + v},
		"web/.envrc":   {"export MYSQL_PWD=" + v},
		"deploy/values.yaml": {"password: " + v, "  - DB_PASSWORD=" + v, "  dbPassword: " + v + " # the database", "auth: {user: a, pwd: " + v + "}", `"client_secret": ` + v,
			"auth: {password: " + v + "}", "auth: { password: " + v + ", user: a }", "auth: {pwd: " + v + ", user: a}",
			"- {password: " + v + "}", "db: {auth: {password: " + v + "}}", "db: { auth: { password: " + v + " } }"},
		"a.yml":        {"api-key: " + v, "pass: " + lettersOnly},
		"a.ini":        {"password = " + v, "secret = " + v + " ; rotated"},
		"a.conf":       {"admin.password=" + v},
		"a.cfg":        {"Password: " + v},
		"a.toml":       {"password = " + v},
		"a.properties": {"spring.datasource.password=" + v},
	}
	sc := mustScanner(t, Config{})
	for name, all := range lines {
		for _, line := range all {
			got := sc.Scan(name, []byte("# first\n"+line+"\n"))
			var at []int
			for _, f := range got {
				if f.Kind == pwKind {
					at = append(at, f.Line)
				}
			}
			if len(at) != 1 || at[0] != 2 {
				t.Errorf("%s: %q: %v", name, strings.ReplaceAll(line, v, "<v>"), got)
			}
		}
	}
}
