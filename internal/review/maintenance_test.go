package review

import "testing"

func TestSetupGitRunsNoMaintenance(t *testing.T) {
	// covers: A4
	t.Parallel()
	r := newRepo(t)
	for setting, want := range map[string]string{"maintenance.auto": "false", "gc.auto": "0"} {
		if got, err := r.run("config", "--get", setting); err != nil || got != want {
			t.Errorf("%s = %q (%v), want %q", setting, got, err, want)
		}
	}
}
