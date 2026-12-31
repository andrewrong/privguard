package privguard

import (
	"strings"
	"testing"
)

// Every env file is refused as .env is, whatever it is called in front; a
// template is not.
//
// covers: A4
func TestEnvFileNamesRefused(t *testing.T) {
	t.Parallel()
	refused := []string{".env", ".env.local", "prod.env", "deploy/Staging.ENV", ".envrc", "web/.envrc"}
	templates := []string{".env.example", "prod.env.example", "web.env.sample", "prod.env.template"}
	files := map[string]string{"a.txt": "x\n"}
	r := newGateRepo(t, files)
	added := map[string]string{}
	for _, name := range append(append([]string{}, refused...), templates...) {
		added[strings.ToLower(name)] = "A=1\n"
	}
	r.commit("add", noreplyAddr, added)
	pushed := describe(refusal(t, r.check("")))
	for _, name := range refused {
		if got := Scan(name, []byte("A=1\n")); len(got) != 1 || got[0].Kind != "forbidden-file" {
			t.Errorf("%s: %v", name, got)
		}
		if at := strings.ToLower(name) + "@"; !strings.Contains(pushed, at) {
			t.Errorf("%s: not refused at a push", name)
		}
	}
	for _, name := range templates {
		if got := Scan(name, []byte("A=1\n")); len(got) != 0 {
			t.Errorf("template %s: %v", name, got)
		}
		if strings.Contains(pushed, "\n"+name+"@") || strings.HasPrefix(pushed, name+"@") {
			t.Errorf("template %s: refused at a push", name)
		}
	}
	// A name that ends like an image stays no image when it is an env file.
	if approvable("x/.env.png") || !approvable("x/env.png") {
		t.Errorf("approvable")
	}
}
