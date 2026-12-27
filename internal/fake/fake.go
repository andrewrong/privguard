// Package fake turns a real JSON document into fake data fit for tests and
// samples: the structure, the field names and the types stay, the values go.
package fake

import "fmt"

// Options say how to fake a document.
type Options struct {
	Seed int64    // the same seed and document shape give the same result
	Keep []string // field names whose whole subtree stays as it is
}

// JSON returns the fake of the JSON document input, indented by two spaces. The
// error is a *Refusal when the result would hold a value that was not kept, or
// a key looks like data. No error holds a value of the document.
func JSON(input []byte, opt Options) ([]byte, error) {
	root, err := parse(input)
	if err != nil {
		return nil, err
	}
	if err := keepFields(root, opt.Keep); err != nil {
		return nil, err
	}
	checker, err := newChecker(root)
	if err != nil {
		return nil, err
	}
	if err := checker.checkKeys(root); err != nil {
		return nil, err
	}
	newFaker(opt.Seed).replace(root)
	if err := checker.check(root); err != nil {
		return nil, err
	}
	return root.render()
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
