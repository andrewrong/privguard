package privguard

import (
	"strings"
	"testing"
)

// What only refers to a password, stands for one or cannot be one passes, as
// does every file that is no configuration file.
//
// covers: A2
func TestUnquotedPasswordAllowed(t *testing.T) {
	t.Parallel()
	v := plainValue()
	// line is a key and a value, joined here so that no tracked line is one.
	line := func(key, value string) string { return j(key, ": ", value) }
	password := func(value string) string { return line("password", value) }
	files := map[string][]string{
		"a.yaml": {
			password("$DB_PASSWORD"), password("${DB_PASSWORD}"), password("${DB_PASSWORD:-}"), password("$(cat/run/x)"),
			password("{{.Values.pw}}"), password("{{ .Values.pw }}"), password("<your-password>"), password("!vault"),
			password("!secret db_password"), password("*default_password"), password("%DB_PASSWORD%"),
			"auth: {password: ${DB_PASSWORD}, user: a}",
			"run: ${PASSWORD:-" + v + "}", "auth: {user: ${DB_PASSWORD:-" + v + "}}",
			password("changeme"), password("changeme123"), password("example-value"), password("your-password-here"),
			password("xxxxxxxx"), password("abc-xxxx-def"), password("********"), password("password"), password("testpassword"),
			password("test-password"), password("my_secret_token"),
			password("true"), password("disabled: yes"), password("123456789012"), password("1.234.567.8"),
			password("/run/secrets/db_password"), password("./secrets/db"), password("../keys/db_pass"), password("~/keys/dbpass"),
			password("secrets/db_password.txt"), password("https://vault.example.com/v1/db"), password("vault://kv/db/main"),
			password("set it in the environment"), password("# " + v), password("short12 # " + v), password("请输入至少八位的密码"),
			password(`"${DB_PASSWORD}"`), line("token", "abcdefghij"), line("secret", "my-app-tls"), line("api_key", "12345678"),
			// Text with spaces behind a "," or a "{" opens no value either.
			"# takes a user, " + password("required for login"), "auth: {" + password("provided in the vault") + "}",
			"auth: {user: a, " + password("requested at start") + "}", "# either {" + password("required at login"),
			line("password_file", v), line("secretName", v), line("compass", v), line("bypass", v), line("passphrase_hint", v),
		},
		"a.env": {"PASSWORD=", "PASSWORD=$OTHER", "PASSWORD=$(pass show db)", "PASSWORD=`pass show db`", "PWD=/var/lib/app"},
		// Files that are no configuration.
		"a.go":            {password(v), "password = " + v},
		"a.md":            {password(v)},
		"a.txt":           {password(v)},
		"a.sh":            {"PASSWORD=" + v},
		"a.json":          {password(v)},
		"environment":     {"PASSWORD=" + v},
		"env.py":          {"password = " + v},
		"a.env.go":        {"password = " + v},
		"dir.yaml/a.text": {password(v)},
	}
	sc := mustScanner(t, Config{})
	for name, lines := range files {
		for _, l := range lines {
			if got := sc.Scan(name, []byte(l+"\n")); has(got, pwKind) {
				t.Errorf("%s: %q refused", name, strings.ReplaceAll(l, v, "<v>"))
			}
		}
	}
	// A value that only looks a little like an allowed one is still refused.
	for name, lines := range map[string][]string{
		"a.env": {"PASSWORD=!" + v, "PASSWORD=*" + v, "PASSWORD=$" + v + "!x", "PASSWORD=" + v + "/x", "PASSWORD=test" + v, "PASSWORD='" + v, "PASSWORD=" + v + "#tail"},
		"a.yaml": {password(v + " # ${X}"), password("Test-" + v),
			"auth: {" + password(v), "auth: {" + password(v) + " }", "auth: [{" + password(v) + " } ]", "seen, " + password(v) + " ,",
			"seen, " + password(v) + " ]", "auth: {" + password(v) + " # rotated", "auth: {" + password(v) + "\t; rotated"},
	} {
		for _, l := range lines {
			if got := sc.Scan(name, []byte(l+"\n")); !has(got, pwKind) {
				t.Errorf("%s: %q passes", name, strings.ReplaceAll(l, v, "<v>"))
			}
		}
	}
}
