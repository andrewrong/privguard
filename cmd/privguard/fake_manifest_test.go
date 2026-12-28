package main

import (
	"strings"
	"testing"
)

// covers: A3
func TestFakeCheckRefusesMiscasedManifest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fakeOut(t, dir, `{"who":"Zorptown"}`, "a.fake.json").want(t, "written", 0)
	written := read(t, dir, "a.fake.meta.json")
	check := func() result { return invoke(t, dir, "", nil, "fake", "--check", "a.fake.json") }
	rename := func(from, to string) string {
		return strings.Replace(written, `"`+from+`"`, `"`+to+`"`, 1)
	}
	again := func(member string) string { return strings.Replace(written, "{", "{"+member+",", 1) }
	for name, manifest := range map[string]string{
		"Version":          rename("version", "Version"),
		"Generator":        rename("generator", "Generator"),
		"Keep":             rename("keep", "Keep"),
		"SHA256":           rename("sha256", "SHA256"),
		"Keep_Hidden":      again(`"Keep_Hidden": 1`),
		"a long s":         rename("version", "ver\u017fion"),
		"version twice":    again(`"version": 1`),
		"sha256 twice":     again(`"sha256": ""`),
		"both writings":    again(`"Version": 1`),
		"newer in capital": rename("version", "Version\": 2, \"x"),
	} {
		write(t, dir, "a.fake.meta.json", manifest)
		check().want(t, name, 1, "a.fake.json: the manifest cannot be read")
	}
	write(t, dir, "a.fake.meta.json", written)
	check().want(t, "as written", 0)
}
