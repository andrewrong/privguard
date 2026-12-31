package privguard

import (
	"context"
	"strings"
	"testing"
)

// What PushGate asks of gitleaks:allow changes no other entry point.
func TestMarkersUnchangedElsewhere(t *testing.T) {
	t.Parallel()
	body := markedPassword(gitleaksAllow) + "var t = \"" + ghToken() + "\" // " + gitleaksAllow + "\n"
	r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("work", noreplyAddr, map[string]string{"a.go": body})
	push := []PushRef{{"refs/heads/main", r.rev("HEAD"), "refs/heads/main", strings.Repeat("0", 40)}}
	if err := (PushCheck{}).Check(context.Background(), r.dir, push); err != nil {
		t.Errorf("check-push: %v", err)
	}
	if got := Scan("a.go", []byte(body)); len(got) != 0 {
		t.Errorf("Scan: %v", got)
	}
	sc := mustScanner(t, Config{})
	if got := sc.ScanText("title", body); len(got) != 0 {
		t.Errorf("ScanText: %v", got)
	}
}
