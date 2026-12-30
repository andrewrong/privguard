package hooks_test

import "testing"

func TestSetupGitRunsNoMaintenance(t *testing.T) {
	// covers: A4
	a := newAccount(t)
	for setting, want := range map[string]string{"maintenance.auto": "false", "gc.auto": "0"} {
		a.must(a.repo, "sh", "-c", `test "$(git config --get "$1")" = "$2"`, "sh", setting, want)
	}
}
