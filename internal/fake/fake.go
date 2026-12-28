// Package fake turns a real JSON document into fake data fit for tests and
// samples: the structure, the field names and the types stay, the values go.
package fake

import (
	"fmt"
	"slices"

	"github.com/andrewrong/privguard/internal/manifest"
)

// Options say how to fake a document.
type Options struct {
	Seed int64    // the same seed and document shape give the same result
	Keep []string // field names whose whole subtree stays as it is
}

// JSON returns the fake of the JSON document input, indented by two spaces. The
// error is a *Refusal when the result would hold a value that was not kept, or
// a key looks like data. No error holds a value of the document.
func JSON(input []byte, opt Options) ([]byte, error) {
	out, _, err := build(input, opt)
	return out, err
}

// WithManifest is JSON and the manifest that goes beside the result when it is
// written to a file.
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
	return data, meta, err
}

// build makes the fake and returns what checked it.
func build(input []byte, opt Options) ([]byte, *checker, error) {
	root, err := parse(input)
	if err != nil {
		return nil, nil, err
	}
	if err := keepFields(root, opt.Keep); err != nil {
		return nil, nil, err
	}
	checker, err := newChecker(root)
	if err != nil {
		return nil, nil, err
	}
	if err := checker.checkKeys(root); err != nil {
		return nil, nil, err
	}
	newFaker(opt.Seed).replace(root)
	if err := checker.check(root); err != nil {
		return nil, nil, err
	}
	out, err := root.render()
	return out, checker, err
}

// keepFields marks the fields to keep. A name is not repeated in the error: it
// may be a value given by mistake.
func keepFields(root *node, names []string) error {
	found := map[string]bool{}
	for _, name := range names {
		found[name] = false
	}
	root.keep(found)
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
