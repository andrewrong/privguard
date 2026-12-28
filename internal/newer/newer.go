// Package newer tells a file of a later format from a damaged one. A later
// privguard may add members, so the version is read alone, before the file is
// parsed strictly. A file without a usable version is left to that parse.
package newer

import (
	"encoding/json/v2"
	"errors"
	"os"

	"github.com/BurntSushi/toml"
)

// Err is the error of a file whose version is above the supported one.
var Err = errors.New("written by a newer version of privguard; upgrade it")

// header is all that is read of a JSON file before its version is known.
type header struct {
	Version int64 `json:"version"`
}

// ReadTOML is the content of the file, or Err when its version is above
// supported.
func ReadTOML(file string, supported int64) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	// A map: a field of a struct would take "Version" for the key too.
	var h map[string]any
	if _, err := toml.Decode(string(data), &h); err == nil {
		if version, ok := h["version"].(int64); ok && version > supported {
			return "", Err
		}
	}
	return string(data), nil
}

// JSON is Err when the version of the JSON object data is above supported.
func JSON(data []byte, supported int64) error {
	var h header
	if json.Unmarshal(data, &h) == nil && h.Version > supported {
		return Err
	}
	return nil
}
