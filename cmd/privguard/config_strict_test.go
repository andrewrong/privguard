package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewrong/privguard"
)

func TestConfigKeysAreCaseSensitive(t *testing.T) {
	// covers: A1
	t.Parallel()
	const repo = "version = 1\n[[repo]]\nname = \"demo\"\npath = '/path/to/demo'\nvisibility = \"private\"\n"
	const source = "version = 1\n[[vault]]\nname = \"example\"\n"
	for name, config := range map[string]string{
		"version":       "Version = 1\n",
		"table":         "version = 1\n[[Repo]]\nname = \"demo\"\npath = '/path/to/demo'\nvisibility = \"private\"\n",
		"name":          "version = 1\n[[repo]]\nNAME = \"demo\"\npath = '/path/to/demo'\nvisibility = \"private\"\n",
		"path":          "version = 1\n[[repo]]\nname = \"demo\"\nPath = '/path/to/demo'\nvisibility = \"private\"\n",
		"both writings": repo + "Path = '/path/to/other'\n",
		"a long s":      repo + "\"type\u017f\" = [\".csv\"]\n",
		"nested table":  repo + "[[repo.Approved_Image]]\npath = \"logo.png\"\n",
		"vault key":     source + "Command = [\"source\"]\n",
		"review table":  "version = 1\n[Review]\nmax_calls = 1\n",
		"doctor key":    "version = 1\n[doctor]\nRoots = ['/path/to/projects']\n",
		"newer in name": "Version = 2\n",
	} {
		home := newHome(t, config, word+"\n")
		invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", home).want(t, name, 2, "unknown keys")
		if _, err := privguard.LoadVault(home); err == nil {
			t.Errorf("%s: LoadVault accepts it", name)
		}
	}
}

func TestConfigRefusesBadValues(t *testing.T) {
	// covers: A2
	t.Parallel()
	const head = "version = 1\n[[repo]]\nname = \"demo\"\nvisibility = \"private\"\n"
	const repo = head + "path = '/path/to/demo'\n"
	const image = repo + "[[repo.approved_image]]\n"
	sum := "sha256 = \"" + strings.Repeat("0123456789abcdef", 4) + "\"\n"
	logo := "path = \"logo.png\"\n"
	short := strings.Repeat("ab01", 15)
	check := func(config string) result {
		return invoke(t, t.TempDir(), "hello\n", nil, "check-text", "--home", newHome(t, config, word+"\n"))
	}
	for name, c := range map[string]struct{ config, key, value string }{
		"relative path":   {head + "path = 'zzq/demo'\n", "repo.path", "zzq"},
		"the dot":         {head + "path = '.'\n", "repo.path", ""},
		"another home":    {head + "path = '~zzq/demo'\n", "repo.path", "zzq"},
		"no image path":   {image + sum, "repo.approved_image.path", ""},
		"empty path":      {image + "path = \"\"\n" + sum, "repo.approved_image.path", ""},
		"no sum":          {image + logo, "repo.approved_image.sha256", ""},
		"short sum":       {image + logo + "sha256 = \"" + short + "\"\n", "repo.approved_image.sha256", short},
		"long sum":        {image + logo + "sha256 = \"" + short + "ab01ab\"\n", "repo.approved_image.sha256", short},
		"not hexadecimal": {image + logo + "sha256 = \"" + short + "zzqz\"\n", "repo.approved_image.sha256", "zzq"},
		"upper case sum":  {image + logo + "sha256 = \"" + strings.Repeat("AB01", 16) + "\"\n", "repo.approved_image.sha256", "AB01"},
		"empty type":      {repo + "types = [\".csv\", \"\"]\n", "repo.types", ""},
		"a pattern":       {repo + "types = [\"*.zzq\"]\n", "repo.types", "zzq"},
		"a question mark": {repo + "types = [\".zzq?\"]\n", "repo.types", "zzq"},
		"a directory":     {repo + "types = [\"zzq/.csv\"]\n", "repo.types", "zzq"},
		"a backslash":     {repo + "types = ['zzq\\.csv']\n", "repo.types", "zzq"},
		"a dot":           {repo + "types = [\".\"]\n", "repo.types", ""},
		"two dots":        {repo + "types = [\"..\"]\n", "repo.types", ""},
		"spaces around":   {repo + "types = [\" .zzq\"]\n", "repo.types", "zzq"},
		"a line break":    {repo + "types = [\".zzq\\n\"]\n", "repo.types", "zzq"},
	} {
		got := check(c.config)
		got.want(t, name, 2, c.key)
		if c.value != "" && strings.Contains(got.out+got.err, c.value) {
			t.Errorf("%s: the message holds the value:\n%s", name, got.err)
		}
	}
	for name, config := range map[string]string{
		"a home path": head + "path = '~/demo'\n",
		"an image":    image + logo + sum,
		"types":       repo + "types = [\".csv\", \".tar.gz\", \"Dockerfile.dev\", \"csv\", \"[id].vue\", \"My Notes\"]\n",
	} {
		check(config).want(t, name, 0)
	}
}

func TestConfigAcceptsMissingRepoDirectory(t *testing.T) {
	// covers: A3
	t.Parallel()
	c := newCheckup(t)
	missing := filepath.Join(c.base, "not-mounted")
	before := c.doctor()
	c.config(entry("absent", missing, "public"))
	invoke(t, c.base, "hello\n", nil, "check-text", "--home", c.home).want(t, "check-text", 0)
	// A hint: the exit code is the one of doctor without the entry.
	got := c.doctor()
	got.want(t, "doctor", before.code, "hint: ", "repo.path", "absent")
	if strings.Contains(got.out+got.err, missing) {
		t.Errorf("doctor prints the path:\n%s", got.out)
	}
}
