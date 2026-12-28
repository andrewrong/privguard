// Package manifest describes the file that "privguard fake --out" writes beside
// the fake data: who wrote the data, which fields were kept and the checksum of
// the data. It tells a later change of the data; no rule reads it.
package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	"github.com/andrewrong/privguard/internal/newer"
)

// A data file <name>.fake.json or <name>.fake.jsonl has the manifest
// <name>.fake.meta.json, so only one of the two can be there.
const suffix = ".fake.meta.json"

var dataSuffixes = [...]string{".fake.json", ".fake.jsonl"}

const (
	version   = 1
	generator = "privguard fake"
	// maxHidden bounds keep_hidden. Anyone can write a manifest, and review
	// puts the number into a prompt: a larger one could carry data there.
	maxHidden = 999
)

// Why a manifest and the data beside it do not go together.
var (
	ErrUnreadable = errors.New("the manifest cannot be read")
	ErrChanged    = errors.New("changed since it was generated")
	ErrShared     = errors.New("a .fake.json and a .fake.jsonl of one name share the manifest; rename one")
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
// data is not named <name>.fake.json or <name>.fake.jsonl.
func Name(data string) (name string, ok bool) {
	for _, end := range dataSuffixes {
		stem, ok := strings.CutSuffix(data, end)
		if ok && stem != "" && !strings.HasSuffix(stem, "/") {
			return stem + suffix, true
		}
	}
	return "", false
}

// DataNames are the data files the manifest name may belong to; nil when name
// is no manifest.
func DataNames(name string) []string {
	stem, ok := strings.CutSuffix(name, suffix)
	if !ok {
		return nil
	}
	return []string{stem + dataSuffixes[0], stem + dataSuffixes[1]}
}

// Other is the data file that would have the same manifest as data, a name
// that Name accepts.
func Other(data string) string {
	if stem, ok := strings.CutSuffix(data, dataSuffixes[0]); ok {
		return stem + dataSuffixes[1]
	}
	return strings.TrimSuffix(data, dataSuffixes[1]) + dataSuffixes[0]
}

// Encode is the manifest of data; hidden counts the kept names left out of keep.
func Encode(data []byte, keep []string, hidden int) ([]byte, error) {
	if hidden > maxHidden {
		return nil, fmt.Errorf("write the manifest: more than %d kept names look like data; keep fewer", maxHidden)
	}
	out, err := json.MarshalIndent(Manifest{Version: version, Generator: generator,
		Keep: append([]string{}, keep...), Hidden: hidden, SHA256: sum(data)}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("write the manifest: %w", err)
	}
	return append(out, '\n'), nil
}

// Verify reports whether meta is the manifest of data: nil, ErrUnreadable,
// ErrChanged or an error that is newer.Err.
func Verify(data, meta []byte) error {
	_, err := Read(data, meta)
	return err
}

// Read is the manifest meta of data, with the errors of Verify.
func Read(data, meta []byte) (Manifest, error) {
	// Before the strict parse: a later format may have members of its own.
	if err := newer.JSON(meta, version); err != nil {
		return Manifest{}, fmt.Errorf("the manifest: %w", err)
	}
	// Version 2 of the package: names match in their case only, and a name that
	// is there twice or text after the object is an error.
	var m Manifest
	if err := jsonv2.Unmarshal(meta, &m, jsonv2.RejectUnknownMembers(true)); err != nil || m.Version != version || m.Generator != generator || len(m.SHA256) != 2*sha256.Size ||
		m.Hidden < 0 || m.Hidden > maxHidden {
		return Manifest{}, ErrUnreadable
	}
	if m.SHA256 != sum(data) {
		return Manifest{}, ErrChanged
	}
	return m, nil
}

func sum(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}
