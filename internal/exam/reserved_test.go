package exam

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// covers: A3
func TestExamPinsEmailRelaxations(t *testing.T) {
	raw, err := fs.ReadFile(Files(), "reserved.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pin := string(raw)
	// The pin changed one way stands for the lists changed the other way.
	change := func(t *testing.T, old, new string) []string {
		t.Helper()
		changed := strings.Replace(pin, old, new, 1)
		if changed == pin && old != "" {
			t.Fatalf("nothing was replaced: %q", old)
		}
		fsys := withCases(t, "- {id: q, op: text}\n")
		fsys["reserved.yaml"].Data = []byte(changed)
		return problems(t, fsys)
	}
	if got := change(t, "", ""); len(got) > 0 {
		t.Errorf("as built: %q", got)
	}
	for list, entry := range map[string]string{
		"suffixes": "invalid", "domains": "example.org", "hosts": "host.docker.internal", "asset_extensions": "webp",
	} {
		t.Run(list, func(t *testing.T) {
			line := "  - " + entry + "\n"
			for name, c := range map[string]struct{ old, new, problem string }{
				"an entry added": {line, "", "reserved " + list + ": not in the pinned list: " + entry},
				"an entry gone":  {line, line + "  - zq-gone\n", "reserved " + list + ": missing: zq-gone"},
			} {
				if got, want := change(t, c.old, c.new), []string{c.problem}; !slices.Equal(got, want) {
					t.Errorf("%s: problems %q, want %q", name, got, want)
				}
			}
		})
	}

	// Addresses that only look like the ones let through must hit.
	var refused []string
	for _, c := range embedded(t).Cases {
		for _, h := range c.Want {
			if h.Kind == "email" && h.File == "stdin" && !h.Warn {
				refused = append(refused, string(c.Lines[h.Line-1]))
			}
		}
	}
	for what, shape := range map[string]string{
		"noreply inside a name, in front": `^\w+-noreply@`,
		"noreply inside a name, behind":   `^noreply-\w+@`,
		"no-reply inside a name":          `^no-reply-\w+@`,
		"donotreply inside a name":        `^\w+donotreply@`,
		"a bot name":                      `^bot@`,
		"a name ending in bot":            `^\w+-bot@`,
		"noreply inside a label":          `@\w*noreply-\w+\.zz$|@\w+noreply\.zz$`,
		"no-reply as a label":             `@no-reply\.`,
		"bot as a label":                  `@bot\.`,
		"a reserved domain in front":      `@example\.com\.zz$`,
		"a reserved suffix in front":      `@\w+\.test\.zz$`,
	} {
		re := regexp.MustCompile(shape)
		if !slices.ContainsFunc(refused, re.MatchString) {
			t.Errorf("no case that must hit: %s", what)
		}
	}
}
