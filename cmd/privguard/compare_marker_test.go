package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// covers: A6
func TestCompareCountsUnregisteredMarkers(t *testing.T) {
	t.Parallel()
	value := "Zk9qP2" + "mX7vLw"
	line := "pass" + "word = \"" + value + "\" // gitleaks" + ":allow"
	for _, visibility := range []string{"private", "public"} {
		t.Run(visibility, func(t *testing.T) {
			t.Parallel()
			repo := newRepo(t)
			commit(t, repo, ".privguard/allow.yaml", reasons)
			publish(t, repo)
			commit(t, repo, "b.go", "x\n"+line+"\n"+line+" privguard"+":allow sample\n")
			home := newHome(t, registered(repo, visibility, ""), word+"\n")
			r := compareHomes(t, home, home, repo)
			r.want(t, "an unregistered marker", 0, filepath.Base(repo), "b.go@", ":2: password-literal",
				"privguard compare: 1 hit(s) pass only by an unregistered gitleaks:allow")
			if strings.Contains(r.out, ":3:") || strings.Contains(r.out, value) {
				t.Errorf("a registered marker or the value is listed:\n%s", r.out)
			}
		})
	}
}
