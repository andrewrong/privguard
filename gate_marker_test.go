package privguard

import (
	"strings"
	"testing"
)

// markedPassword is a made-up password literal on a line that ends in comment.
func markedPassword(comment string) string {
	return j("pass", "word = \"", "Zk9qP2", "mX7vLw", "\"") + " // " + comment + "\n"
}

// covers: A1
func TestPushGateUnregisteredMarker(t *testing.T) {
	t.Parallel()
	for name, comment := range map[string]string{
		"gitleaks alone":     gitleaksAllow,
		"with an unknown id": gitleaksAllow + " " + j("privguard:", "allow nobody"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
			r.commit("work", noreplyAddr, map[string]string{"a.go": markedPassword(comment)})
			got := describe(refusal(t, r.check("")))
			if !strings.Contains(got, "a.go@") || !strings.Contains(got, ":1: "+passwordKind+" [P1]") {
				t.Errorf("findings:\n%s", got)
			}
		})
	}
}

// covers: A3
func TestPushGateSelfRegistration(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("self-exempt", noreplyAddr, map[string]string{
		".privguard/allow.yaml": "reasons:\n  - id: mine\n    why: added by the change\n",
		"a.go":                  markedPassword(gitleaksAllow + " " + j("privguard:", "allow mine")),
	})
	r.commit("use it again", noreplyAddr, map[string]string{
		"b.go": markedPassword(gitleaksAllow + " " + j("privguard:", "allow mine")),
	})
	got := describe(refusal(t, r.check("")))
	for _, want := range []string{"a.go@", "b.go@"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

// covers: A4
func TestUnregisteredMarkerMessage(t *testing.T) {
	t.Parallel()
	r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("work", noreplyAddr, map[string]string{"a.go": "x\n" + markedPassword(gitleaksAllow)})
	ref := refusal(t, r.check(""))
	for name, text := range map[string]string{"Error": ref.Error(), "Report": ref.Report("push")} {
		for _, want := range []string{"a.go@", ":2", passwordKind, "not registered", ".privguard/allow.yaml",
			"base commit", j("privguard:", "allow <id>")} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q:\n%s", name, want, text)
			}
		}
		if strings.Contains(text, "mX7vLw") {
			t.Errorf("%s repeats the value:\n%s", name, text)
		}
		if got := Redact(text); got != text {
			t.Errorf("%s does not pass its own rules:\n%s", name, got)
		}
	}
	// The note is no finding line of its own.
	if got := ParseReport(ref.Report("push")); len(got) != 1 || got[0].File != "a.go" || got[0].Line != 2 {
		t.Errorf("parsed report: %v", got)
	}
	// A refusal that no marker is part of says nothing of registration.
	r = newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("work", noreplyAddr, map[string]string{"a.go": markedPassword("plain")})
	ref = refusal(t, r.check(""))
	if strings.Contains(ref.Error(), "not registered") || strings.Contains(ref.Report("push"), "not registered") {
		t.Errorf("note without a marker:\n%s", ref.Report("push"))
	}
}

func TestPushGateRegisteredMarker(t *testing.T) {
	t.Parallel()
	mark := j("privguard:", "allow fixture")
	token := "var t = \"" + ghToken() + "\" // "
	r := newGateRepo(t, map[string]string{".privguard/allow.yaml": "reasons:\n  - id: fixture\n    why: a test value\n"})
	r.commit("work", noreplyAddr, map[string]string{
		"a.go": markedPassword(gitleaksAllow+" "+mark) + markedPassword(mark),
		"b.go": token + gitleaksAllow + " " + mark + "\n",
	})
	if err := r.check(""); err != nil {
		t.Fatalf("registered markers: %v", err)
	}
	// A registered reason without gitleaks:allow still exempts no token.
	r.commit("token", noreplyAddr, map[string]string{"c.go": token + mark + "\n"})
	if got := describe(refusal(t, r.check(""))); !strings.Contains(got, "c.go@") {
		t.Errorf("findings:\n%s", got)
	}
}
