package main

import (
	"path/filepath"
	"testing"
	"unicode/utf16"
)

// covers: A3
func TestTermsNotUTF8Refused(t *testing.T) {
	t.Parallel()
	repo := newRepo(t)
	var wide []byte
	for _, u := range utf16.Encode([]rune("\ufeff" + word + "\n")) {
		wide = append(wide, byte(u), byte(u>>8))
	}
	lists := map[string]string{"UTF-16": string(wide), "GBK": word + " \xb4\xfa\xba\xc5\n"}
	for name, data := range lists {
		for _, list := range []string{"global", "demo"} {
			for more, required := range map[string]string{"": "optional", requireTerms: "required"} {
				t.Run(name+" "+list+" "+required, func(t *testing.T) {
					t.Parallel()
					home := newHome(t, registered(repo, "private", more), word+"\n")
					write(t, home, "words/demo.txt", word+"\n")
					write(t, home, "words/"+list+".txt", data)
					for command, got := range requiredCommands(t, repo, home) {
						got.want(t, command, 2, "words/"+list+".txt", "not UTF-8")
						if got.out != "" {
							t.Errorf("%s: stdout %q, want nothing", command, got.out)
						}
					}
				})
			}
		}
		t.Run(name+" compare", func(t *testing.T) {
			t.Parallel()
			good := newHome(t, registered(repo, "private", ""), word+"\n")
			bad := newHome(t, registered(repo, "private", ""), data)
			compareHomes(t, good, bad, repo).want(t, "new side", 2, filepath.Join("words", "global.txt"), "not UTF-8")
			compareHomes(t, bad, good, repo).want(t, "old side", 2, "not UTF-8")
		})
		t.Run(name+" doctor", func(t *testing.T) {
			t.Parallel()
			// Doctor reads the global list for each repository under a root.
			roots := "[doctor]\nroots = ['" + repo + "']\n"
			home := newHome(t, registered(repo, "private", "")+roots, data)
			got := invoke(t, t.TempDir(), "", nil, "doctor", "--home", home)
			got.want(t, "doctor", 1, "not UTF-8")
		})
	}
}
