// Package manifest describes the file that "privguard fake --out" writes beside
// the fake data: who wrote the data, which fields were kept and the checksum of
// the data. It tells a later change of the data; no rule reads it.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The names of a data file and of its manifest end like this.
const (
	dataSuffix = ".fake.json"
	suffix     = ".fake.meta.json"
)

const (
	version   = 1
	generator = "privguard fake"
)

// Why a manifest and the data beside it do not go together.
var (
	ErrUnreadable = errors.New("the manifest cannot be read")
	ErrChanged    = errors.New("changed since it was generated")
)

// Manifest is the content of the file beside the data.
type Manifest struct {
	Version   int      `json:"version"`
	Generator string   `json:"generator"`
	Keep      []string `json:"keep"` // the names given to --keep
	// Hidden counts the names that are not written: they look like data.
	Hidden int    `json:"keep_hidden,omitempty"`
	SHA256 string `json:"sha256"`
}

// Name is the name of the manifest of the data file data; ok is false when
// data is not named <name>.fake.json.
func Name(data string) (name string, ok bool) {
	stem, ok := strings.CutSuffix(data, dataSuffix)
	if !ok || stem == "" || strings.HasSuffix(stem, "/") {
		return "", false
	}
	return stem + suffix, true
}

// DataName is the data file of the manifest name; ok is false when name is no
// manifest.
func DataName(name string) (data string, ok bool) {
	stem, ok := strings.CutSuffix(name, suffix)
	if !ok {
		return "", false
	}
	return stem + dataSuffix, true
}

// Encode is the manifest of data; hidden counts the kept names left out of keep.
func Encode(data []byte, keep []string, hidden int) ([]byte, error) {
	out, err := json.MarshalIndent(Manifest{Version: version, Generator: generator,
		Keep: append([]string{}, keep...), Hidden: hidden, SHA256: sum(data)}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("write the manifest: %w", err)
	}
	return append(out, '\n'), nil
}

// Verify reports whether meta is the manifest of data: nil, ErrUnreadable or
// ErrChanged.
func Verify(data, meta []byte) error {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(meta))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || m.Version != version || m.Generator != generator || len(m.SHA256) != 2*sha256.Size {
		return ErrUnreadable
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrUnreadable
	}
	if m.SHA256 != sum(data) {
		return ErrChanged
	}
	return nil
}

func sum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}
