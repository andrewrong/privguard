package privguard

import (
	"strings"
	"testing"
)

// unquotedLines are the forms of a configuration file that give key the value.
// They are joined here so that no tracked line assigns one.
func unquotedLines(key, value string) map[string]string {
	return map[string]string{
		"a.yaml":   j(key, ": ", value),
		"a.env":    j(key, "=", value),
		"b.yaml":   j("auth: {", key, ": ", value, "}"),
		"b.yml":    j("auth: {user: a, ", key, ": ", value, ", port: 1}"),
		"app.toml": j(key, " = ", value, " # note"),
	}
}

// A value that is wholly encrypted content, a reference or a placeholder is no
// password written out.
//
// covers: A3
func TestUnquotedPasswordReferencesAllowed(t *testing.T) {
	t.Parallel()
	v := plainValue()
	values := []string{
		j("ENC[AES256_GCM,data:", v, ",iv:", v, "=,tag:", v, "==,type:str]"),
		j("ENC[", v, "]"), j("ENC(", v, "+/=)"),
		"os.environ/DB_PASSWORD", "process.env.DB_PASSWORD", "secrets.DB_PASSWORD",
		"ENV[DB_PASSWORD]", "env(DB_PASSWORD)", "$__file{/etc/secrets/db_pass}",
		"vault:secret/data/db#password", "vault:kv/db",
		j("arn:aws:secretsmanager:eu-west-1:", "000000000000", ":secret:prod/db-Ab12Cd"),
		"arn:aws:ssm:eu-west-1::parameter/db/pass1",
		"[[db_password]]", "((db_password))", "@dbPassword1@", "@@DB_PASSWORD@@", "__DB_PASSWORD__",
		"REPLACE_ME", "DB_ADMIN_PASSWORD",
	}
	sc := mustScanner(t, Config{})
	for _, value := range values {
		for _, key := range []string{"password", "client_secret"} {
			for name, line := range unquotedLines(key, value) {
				if got := sc.Scan(name, []byte(line+"\n")); has(got, pwKind) {
					t.Errorf("%s: %s %q refused", name, key, strings.ReplaceAll(value, v, "<v>"))
				}
			}
		}
	}
}

// Words of a translation catalog, the name of a piece of an interface and the
// name of a resource are no password either.
//
// covers: A4
func TestUnquotedPasswordNamesAllowed(t *testing.T) {
	t.Parallel()
	sc := mustScanner(t, Config{})
	passes := func(name, key, value string) {
		t.Helper()
		for form, line := range unquotedLines(key, value) {
			file := name + "/" + form
			if got := sc.Scan(file, []byte(line+"\n")); has(got, pwKind) {
				t.Errorf("%s: %s %q refused", file, key, value)
			}
		}
	}
	// Words of any script, in the directories of translations.
	for _, dir := range []string{"locale", "locales", "i18n", "l10n", "lang", "langs", "translations", "web/Locales/es"} {
		for _, value := range []string{"Contraseña", "Passwort", "Wachtwoord", "Пароль"} {
			passes(dir, "password", value)
		}
	}
	for _, value := range []string{"PasswordInput", "ResetPasswordForm", "enterPassword"} {
		passes("config", "password", value)
	}
	for _, key := range []string{"secret", "token", "api_key", "apikey", "tls.secret"} {
		for _, value := range []string{"my-app-tls-v2", "db-credentials-001", "web-v12-signing-key", "session-key-7"} {
			passes("deploy", key, value)
		}
	}
}

// A value that is only in part one of the allowed forms is refused.
func TestUnquotedPasswordPartialReferenceRefused(t *testing.T) {
	t.Parallel()
	v := plainValue()
	sc := mustScanner(t, Config{})
	refused := func(name, key, value string) {
		t.Helper()
		for form, line := range unquotedLines(key, value) {
			file := name + "/" + form
			if got := sc.Scan(file, []byte(line+"\n")); !has(got, pwKind) {
				t.Errorf("%s: %s %q passes", file, key, strings.ReplaceAll(value, v, "<v>"))
			}
		}
	}
	for _, value := range []string{
		j("ENC[", v, "]", v), j(v, "ENC[", v, "]"), j("ENC[", v), j("ENC(", v, ")x"), j("ENC[", v, ")"),
		"os.environ/" + v + "-x", v + "secrets.DB", "secrets." + v + "!", "process.env." + v + ".x",
		"ENV[" + v, "env(" + v + ")x", "vault:" + v, "arn:" + v,
		"[[" + v, "[[" + v + "]]x", "((" + v + ")", "@" + v, "@" + v + "@x", "__" + v, v + "__",
		"REPLACE_ME" + v, "DB_PASSWORD_1x",
	} {
		refused("deploy", "password", value)
	}
	// Outside the directories of translations, and with more than letters.
	refused("config", "password", "Contraseña")
	refused("locales.d", "password", "Wachtwoord")
	refused("locales", "password", "Wachtwoord1")
	refused("config", "password", "PasswordInput2")
	refused("config", "password", "Passwordinput")
	// Names of resources are for keys of secrets and tokens, in that form only.
	refused("config", "password", "my-app-tls-v2")
	for _, value := range []string{"My-app-tls-v2", "app-tls-2024", "app-a1b2-tls", "app-tls-v1234", "app_tls-v2", "app-tls-v2!"} {
		refused("config", "secret", value)
	}
}
