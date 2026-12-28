package configkeys

import (
	"errors"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestProblemOfTypeKeepsTheLineOfSingleTables(t *testing.T) {
	t.Parallel()
	for config, want := range map[string]string{
		"version = \"one\"\n":        "line 1: a value of the wrong type (key version)",
		"[review]\nmax_calls = []\n": "line 2: a value of the wrong type (key review.max_calls)",
		// The decoder would give the line of the last entry.
		"[[repo]]\nname = 1\n[[repo]]\nname = \"b\"\n": "a value of the wrong type (key repo.name)",
	} {
		var cfg struct {
			Version int `toml:"version"`
			Review  struct {
				MaxCalls int `toml:"max_calls"`
			} `toml:"review"`
			Repos []struct {
				Name string `toml:"name"`
			} `toml:"repo"`
		}
		_, err := toml.Decode(config, &cfg)
		if err == nil {
			t.Fatal(errors.New("decoded: " + config))
		}
		if got := Problem(err); got != want {
			t.Errorf("%q: %q, want %q", config, got, want)
		}
	}
}
