package main

import (
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
)

// covers: A1
func TestConfigErrorsNeverHoldValues(t *testing.T) {
	t.Parallel()
	const head = "version = 1\n"
	const repo = head + "[[repo]]\nname = \"demo\"\n"
	const source = head + "[[vault]]\nname = \"example\"\n"
	const huge = "99999999999999999999"
	for name, c := range map[string]struct{ config, key string }{
		"no quotes":            {repo + "path = zzq/demo\n", "repo.path"},
		"open string":          {repo + "path = \"zzq\n", "repo.path"},
		"a bad escape":         {repo + "path = \"\\qzzq\"\n", "repo.path"},
		"a bad date":           {head + "[review]\nmax_calls = 2001-99-99\n", "review.max_calls"},
		"a bad number":         {head + "[review]\nmax_calls = 0" + huge + "\n", "review.max_calls"},
		"a number too large":   {source + "max_age_days = " + huge + "\n", "vault.max_age_days"},
		"a key twice":          {head + "zzq = 1\nzzq = 2\n", ""},
		"a table twice":        {head + "[zzq]\n[zzq]\n", ""},
		"a value and a table":  {head + "zzq = 1\n[zzq.zzr]\n", ""},
		"text for a number":    {"version = \"zzq\"\n", "version"},
		"a float for a number": {source + "timeout_seconds = 99.5\n", "vault.timeout_seconds"},
		"text for a list":      {source + "command = \"zzq\"\n", "vault.command"},
		"a number in a list":   {source + "command = [99999]\n", "vault.command"},
	} {
		home := newHome(t, c.config, word+"\n")
		got := invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", home)
		got.want(t, name, 2, "config.toml cannot be read", c.key)
		_, err := privguard.LoadVault(home)
		if err == nil {
			t.Errorf("%s: LoadVault accepts it", name)
			continue
		}
		if !strings.Contains(err.Error(), c.key) {
			t.Errorf("%s: LoadVault does not name %s: %v", name, c.key, err)
		}
		for entry, message := range map[string]string{"command": got.out + got.err, "LoadVault": err.Error()} {
			for _, value := range []string{"zz", "999", "99.5", "2001"} {
				if strings.Contains(message, value) {
					t.Errorf("%s: the message of %s holds %q of the file:\n%s", name, entry, value, message)
				}
			}
		}
	}
}

func TestConfigSyntaxErrorNamesLine(t *testing.T) {
	t.Parallel()
	const head = "version = 1\n# a comment\n"
	for name, config := range map[string]string{
		"no quotes":          head + "name = zzq\n",
		"open string":        head + "name = \"zzq\n",
		"a number too large": head + "name = 99999999999999999999\n",
		"a key twice":        "version = 1\nname = 1\nname = 2\n",
		"no value":           head + "name =\n",
	} {
		home := newHome(t, config, word+"\n")
		invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", home).want(t, name, 2, "line 3")
		if _, err := privguard.LoadVault(home); err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Errorf("%s: LoadVault: %v", name, err)
		}
	}
}

// A key that is not in the list of configkeys would be left out of a message.
func TestConfigErrorsKnowEveryKey(t *testing.T) {
	t.Parallel()
	for _, key := range configKeys() {
		home := newHome(t, "version = 1\n"+key+" = zzq\n", word+"\n")
		invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", home).want(t, key, 2, "(key "+key+")")
	}
}
