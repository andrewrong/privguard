package privguard

import "testing"

// covers: A2
func TestFileLineReferences(t *testing.T) {
	t.Parallel()
	for _, f := range [][2]string{
		{"main", ".tf:12"}, {"modules/net/prod", ".tfvars:34"}, {"build", ".gradle:56"}, {"yarn", ".lock:78"},
		{"nginx", ".conf:90"}, {"pom", ".xml:123"}, {"ios/View", ".mm:45"}, {"Dockerfile", ":12"},
		{"Makefile", ":34"}, {"docker/Dockerfile", ".prod:12"}, {"Makefile", ".am:30"},
	} {
		ref := j(f[0], f[1])
		line := "error at " + ref + " here"
		if got := Scan("a.md", []byte(line)); len(got) != 0 {
			t.Errorf("%q: unexpected findings %v", line, kinds(got))
		}
		if got := Redact(line); got != line {
			t.Errorf("%q is masked: %q", line, got)
		}
	}
	for _, host := range []string{
		j("db.zqcorp.", "zz:5432"), j("tf.zqcorp.", "zz:443"), j("lock.", "io:8443"),
		j("dockerfile.zqcorp.", "zz:22"), j("Dockerfile.zqcorp.", "zz:22"), j("makefile.", "zz:8080"),
	} {
		if got := Scan("a.md", []byte("dial "+host)); !has(got, "host-port") {
			t.Errorf("%s: want host-port, got %v", host, kinds(got))
		}
	}
}
