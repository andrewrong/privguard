package privguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// covers: A1
func TestLoadVaultNewerConfigSaysUpgrade(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte("version = 2\nlater = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadVault(home)
	if err == nil || !strings.Contains(err.Error(), "config.toml: written by a newer version of privguard; upgrade it") {
		t.Errorf("got %v", err)
	}
}
