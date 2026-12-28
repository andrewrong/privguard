// Package fake turns a real JSON document into fake data fit for tests and
// samples: the structure, the field names and the types stay, the values go. In
// a plain text it replaces the values it recognises by their shape.
//
// Other programs may use JSON, WithManifest, Check, Text, CheckText, Options and
// Refusal: they are stable and only ever added to. Forms serves privguard's own
// review and carries no such promise.
package fake

import (
	"fmt"
	"slices"

	"github.com/andrewrong/privguard"
	"github.com/andrewrong/privguard/internal/manifest"
)

// Options say how to fake a document.
//
// It is stable: fields are only added, and the zero value of a new one keeps
// the earlier behaviour. Name the fields when building one.
type Options struct {
	Seed int64    // the same seed and document shape give the same result
	Keep []string // field names whose whole subtree stays as it is
	// JSONL reads the input as one JSON value on each line, all of them one
	// document; blank lines stay.
	JSONL bool
	// Scanner is for Check, Text and CheckText: the rules, words and
	// fingerprints of the caller; nil is the built-in rules.
	Scanner *privguard.Scanner
}

// JSON returns the fake of the JSON document input, indented by two spaces, or
// with Options.JSONL of its lines, each written compactly. The
// error is a *Refusal when the result would hold a value that was not kept, or
// a key looks like data. No error holds a value of the document.
//
// It is stable: the interface is only added to.
func JSON(input []byte, opt Options) ([]byte, error) {
	out, _, err := build(input, opt)
	return out, err
}

// WithManifest is JSON and the manifest that goes beside the result when it is
// written to a file. It refuses as JSON does.
//
// It is stable: the interface is only added to.
func WithManifest(input []byte, opt Options) (data, meta []byte, err error) {
	data, checker, err := build(input, opt)
	if err != nil {
		return nil, nil, err
	}
	var names, shown []string
	for _, name := range opt.Keep {
		if slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
		if !checker.hides(name) {
			shown = append(shown, name)
		}
	}
	meta, err = manifest.Encode(data, shown, len(names)-len(shown))
	if err != nil {
		return nil, nil, err
	}
	return data, meta, nil
}

// build makes the fake and returns what checked it.
func build(input []byte, opt Options) ([]byte, *checker, error) {
	doc, err := parseDocument(input, opt.JSONL)
	if err != nil {
		return nil, nil, err
	}
	if err := keepFields(doc.roots, opt.Keep); err != nil {
		return nil, nil, err
	}
	checker, err := newChecker(doc.roots)
	if err != nil {
		return nil, nil, err
	}
	if err := checker.checkKeys(doc.roots); err != nil {
		return nil, nil, err
	}
	faker := newFaker(opt.Seed)
	for _, root := range doc.roots {
		faker.replace(root)
	}
	if err := checker.check(doc.roots); err != nil {
		return nil, nil, err
	}
	out, err := doc.render()
	return out, checker, err
}

// keepFields marks the fields to keep. A name is not repeated in the error: it
// may be a value given by mistake.
func keepFields(roots []*node, names []string) error {
	found := map[string]bool{}
	for _, name := range names {
		found[name] = false
	}
	for _, root := range roots {
		root.keep(found)
	}
	for i, name := range names {
		if !found[name] {
			return fmt.Errorf("--keep number %d names no field of the document", i+1)
		}
	}
	return nil
}

// keep marks the fields named in found, at any depth, and all that is below
// them, and records there which names it met.
func (n *node) keep(found map[string]bool) {
	for _, kid := range n.kids {
		kid.kept = n.kept
		if _, named := found[kid.name]; named && n.kind == '{' {
			kid.kept, found[kid.name] = true, true
		}
		kid.keep(found)
	}
}
