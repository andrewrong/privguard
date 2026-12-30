package main

import (
	"strings"
	"testing"
)

// vaultBlock is one [[vault]] with the given lines.
func vaultBlock(lines ...string) string {
	return "[[vault]]\n" + strings.Join(lines, "\n") + "\n"
}

func TestVaultConfigIsStrict(t *testing.T) {
	// covers: A6
	t.Parallel()
	const ok = "version = 1\n"
	name, command := `name = "example"`, `command = ["source", "--all"]`
	check := func(body string) result {
		home := newHome(t, body, word+"\n")
		for _, vault := range []string{"example", "other"} { // refreshed before
			fill(t, home, vault, refreshedAt, total)
		}
		return invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", home)
	}
	check(ok+vaultBlock(name, command)).want(t, "defaults", 0)
	check(ok+vaultBlock(name, command, "timeout_seconds = 5", "max_age_days = 7")+
		vaultBlock(`name = "other"`, command)).want(t, "all keys, two vaults", 0)
	for title, c := range map[string]struct{ body, says string }{
		"duplicate name":  {vaultBlock(name, command) + vaultBlock(name, command), "twice"},
		"names one file":  {vaultBlock(name, command) + vaultBlock(`name = "Example"`, command), "twice"},
		"no name":         {vaultBlock(command), "name"},
		"name with path":  {vaultBlock(`name = "../example"`, command), "name"},
		"no command":      {vaultBlock(name), "command"},
		"empty command":   {vaultBlock(name, "command = []"), "command"},
		"empty program":   {vaultBlock(name, `command = [""]`), "command"},
		"shell line":      {vaultBlock(name, `command = "source --all"`), "config.toml"},
		"zero timeout":    {vaultBlock(name, command, "timeout_seconds = 0"), "timeout_seconds"},
		"endless timeout": {vaultBlock(name, command, "timeout_seconds = 9300000000"), "timeout_seconds"},
		"negative age":    {vaultBlock(name, command, "max_age_days = -1"), "max_age_days"},
		"unknown key":     {vaultBlock(name, command, "password = \"x\""), "unknown keys"},
	} {
		check(ok+c.body).want(t, title, 2, c.says)
	}
}
