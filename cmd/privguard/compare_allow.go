package main

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/andrewrong/privguard"
)

// allowFile reads the file of --allow or --old-allow. Unlike check-push it
// takes no file that may stand for other than what it says: one without an
// entry, with a key it does not know, with a second document or with a why of
// spaces only.
func allowFile(data []byte) ([]string, error) {
	var f struct {
		Reasons []struct {
			ID  string `yaml:"id"`
			Why string `yaml:"why"`
		} `yaml:"reasons"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&f); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one document")
	}
	if len(f.Reasons) == 0 {
		return nil, errors.New("no entry")
	}
	for _, r := range f.Reasons {
		if strings.TrimSpace(r.Why) == "" {
			return nil, errors.New("an entry without why")
		}
	}
	return privguard.ParseAllowReasons(data)
}
