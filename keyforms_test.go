package privguard

import (
	"slices"
	"testing"
)

// covers: A4
func TestMorePrivateKeyHeaders(t *testing.T) {
	t.Parallel()
	pgp := j("-----BEG", "IN PGP PRIV", "ATE KEY BLOCK-----")
	ssh2 := j("---- BEG", "IN SSH2 ENCRYPTED PRIV", "ATE KEY ----")
	for name, line := range map[string]string{
		"pgp":                pgp,
		"ssh2":               j("---- BEG", "IN SSH2 PRIV", "ATE KEY ----"),
		"ssh2 encrypted":     ssh2,
		"pgp in a string":    `key: "` + pgp + `\n"`,
		"ssh2 with its end":  ssh2 + `\n` + j("q7Rk2mXv9LpT4wZs8NcB", "1hJd6FgY3aQe5UoI", "q7Rk2mXv9LpT4wZs") + `\n` + j("---- END SSH2 ENCRYPTED PRIV", "ATE KEY ----"),
		"pem as it was read": pem(),
	} {
		if got := scanKinds(t, Config{}, line); !slices.Equal(got, []string{"private-key"}) {
			t.Errorf("%s: got %v", name, got)
		}
	}
	for name, line := range map[string]string{
		"pgp public key":   j("-----BEG", "IN PGP PUB", "LIC KEY BLOCK-----"),
		"ssh2 public key":  j("---- BEG", "IN SSH2 PUB", "LIC KEY ----"),
		"ssh2 placeholder": ssh2 + " secret " + j("---- END SSH2 ENCRYPTED PRIV", "ATE KEY ----"),
	} {
		if got := scanKinds(t, Config{}, line); len(got) > 0 {
			t.Errorf("%s: got %v, want none", name, got)
		}
	}
}

// covers: A4
func TestURLPasswordWithoutUser(t *testing.T) {
	t.Parallel()
	password := j("Zq7w", "Vx3n")
	alone := func(password, host string) string { return j("redis", "://:", password, "@", host) }
	for name, line := range map[string]string{
		"host":         alone(password, "db.zqcorp."+"zz/0"),
		"port":         alone(password, "db.zqcorp."+"zz:6379"),
		"in quotes":    `url = "` + alone(password, "db.zqcorp."+"zz") + `"`,
		"percent code": alone(password+"%40x", "db.zqcorp."+"zz"),
	} {
		if got := slices.Compact(scanKinds(t, Config{}, line)); !slices.Equal(got, []string{"url-credentials"}) {
			t.Errorf("%s: got %v", name, got)
		}
		if out := Redact(line); out == line {
			t.Errorf("%s: nothing is masked", name)
		}
	}
	for name, line := range map[string]string{
		"reserved host":   alone(password, "db.example.com"),
		"service name":    alone(password, "redis:6379"),
		"variable":        alone("${REDIS_PASSWORD}", "db.zqcorp."+"zz"),
		"bare variable":   alone("$REDIS_PASSWORD", "db.zqcorp."+"zz"),
		"placeholder":     alone("<password>", "db.zqcorp."+"zz"),
		"stars":           alone("****", "db.zqcorp."+"zz"),
		"format":          alone("%s", "db.zqcorp."+"zz"),
		"concatenation":   `"redis://:` + `"+pw+"` + `@db.zqcorp.` + `zz"`,
		"no password":     alone("", "db.zqcorp."+"zz"),
		"a port, no user": j("http", "://:", "8080/x"),
	} {
		if got := scanKinds(t, Config{}, line); slices.Contains(got, "url-credentials") {
			t.Errorf("%s: got %v, want no url-credentials", name, got)
		}
	}
}
