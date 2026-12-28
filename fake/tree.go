package fake

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
)

// node is one JSON value of the document.
type node struct {
	parent *node
	pos    int    // position in the parent, from 0
	name   string // field name, when the parent is an object
	rawKey []byte // the field name as the input writes it
	kind   jsontext.Kind
	raw    []byte // a leaf as the input writes it
	kids   []*node
	kept   bool // the value stays: it or a field around it was named to be kept
	line   int  // on the value of a line of JSONL, the number of that line
}

// syntaxError is where the input stops being one JSON value. It names the place
// only: the decoder's own message quotes the input.
type syntaxError struct{ offset int64 }

func (e *syntaxError) Error() string {
	return fmt.Sprintf("the input is not one valid JSON document (at byte %d)", e.offset)
}

// parse reads the single JSON value of input.
func parse(input []byte) (*node, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(input), jsontext.AllowDuplicateNames(true))
	root := &node{}
	if err := root.read(dec); err != nil {
		return nil, &syntaxError{errorOffset(dec, err)}
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, &syntaxError{errorOffset(dec, err)}
	}
	return root, nil
}

func errorOffset(dec *jsontext.Decoder, err error) int64 {
	var syntax *jsontext.SyntacticError
	if errors.As(err, &syntax) {
		return syntax.ByteOffset
	}
	return dec.InputOffset()
}

func (n *node) read(dec *jsontext.Decoder) error {
	n.kind = dec.PeekKind()
	if n.kind != '{' && n.kind != '[' {
		raw, err := dec.ReadValue()
		n.raw = bytes.Clone(raw)
		return err
	}
	if _, err := dec.ReadToken(); err != nil {
		return err
	}
	for end := n.kind + 2; dec.PeekKind() != end; { // '}' is '{'+2, ']' is '['+2
		kid := &node{parent: n, pos: len(n.kids)}
		if n.kind == '{' {
			key, err := dec.ReadValue()
			if err != nil {
				return err
			}
			kid.rawKey, kid.name = bytes.Clone(key), unquote(key)
		}
		if err := kid.read(dec); err != nil {
			return err
		}
		n.kids = append(n.kids, kid)
	}
	_, err := dec.ReadToken()
	return err
}

// unquote is the text of a JSON string the decoder accepted.
func unquote(raw []byte) string {
	text, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		return "" // not reached: the decoder has checked the string
	}
	return string(text)
}

// render writes the tree, keys as the input writes them.
func (n *node) render(opts ...jsontext.Options) ([]byte, error) {
	var buf bytes.Buffer
	opts = append(opts, jsontext.AllowDuplicateNames(true), jsontext.PreserveRawStrings(true))
	enc := jsontext.NewEncoder(&buf, opts...)
	if err := n.write(enc); err != nil {
		return nil, fmt.Errorf("write the result: %w", err)
	}
	return buf.Bytes(), nil
}

func (n *node) write(enc *jsontext.Encoder) error {
	if n.kind != '{' && n.kind != '[' {
		return enc.WriteValue(n.raw)
	}
	start, end := jsontext.BeginObject, jsontext.EndObject
	if n.kind == '[' {
		start, end = jsontext.BeginArray, jsontext.EndArray
	}
	if err := enc.WriteToken(start); err != nil {
		return err
	}
	for _, kid := range n.kids {
		if kid.rawKey != nil {
			if err := enc.WriteValue(kid.rawKey); err != nil {
				return err
			}
		}
		if err := kid.write(enc); err != nil {
			return err
		}
	}
	return enc.WriteToken(end)
}
