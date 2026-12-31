package privguard

import "testing"

// covers: A3
func TestCommonProjectFilesAccepted(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		".gitmodules", ".dockerignore", "Dockerfile.prod", "deploy/Dockerfile.dev", "go.work", "go.work.sum", "sub/.gitmodules",
	} {
		if got := Scan(name, []byte("plain text\n")); len(got) != 0 {
			t.Errorf("%s: unexpected findings %v", name, kinds(got))
		}
		if got := Scan(name, []byte("by "+email()+"\n")); len(got) != 1 || got[0].Kind != "email" {
			t.Errorf("%s: want the content judged, got %v", name, kinds(got))
		}
	}
	for name, kind := range map[string]string{
		".npmrc": "file-type-not-allowed", "dockerfile.prod": "file-type-not-allowed",
		"other.work": "file-type-not-allowed", "Dockerfile.pem": "forbidden-file", "Dockerfile.env": "forbidden-file",
	} {
		if got := Scan(name, []byte("plain text\n")); !has(got, kind) {
			t.Errorf("%s: want %s, got %v", name, kind, kinds(got))
		}
	}
}
