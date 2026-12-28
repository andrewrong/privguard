package privguard

import "testing"

func TestPushCheckNewTypeDefaultUnchanged(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.commit("new type", noreplyAddr, map[string]string{"a.csv": "x,1\n"})
	line := r.line("refs/heads/main", zeroID)
	var warned []string
	warn := func(text string) { warned = append(warned, text) }
	for name, check := range map[string]PushCheck{
		"public":  {NoMarkers: true, Warn: warn},
		"markers": {Warn: warn},
	} {
		t.Run(name, func(t *testing.T) {
			wantFindings(t, r.push(check, line), "a.csv@", "file-type-not-allowed [P3]")
		})
	}
	if len(warned) != 0 {
		t.Errorf("warned: %q", warned)
	}
}
