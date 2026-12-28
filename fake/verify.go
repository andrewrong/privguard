package fake

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/andrewrong/privguard"
)

// keptRE is the only string a kept value may be: a word of a fixed set, such as
// a status or a currency, and too short and plain to hold anything else.
var keptRE = regexp.MustCompile(`^[A-Za-z_]{1,24}$`)

// Check judges data without the input it was made from: nil when every value
// outside the fields Options.Keep names is written as JSON writes a fake one (or
// is null, a boolean, the empty string or a zero), every kept value is null, a
// boolean or a string of at most 24 ASCII letters and "_", no key looks like
// data and the rules of Options.Scanner match nothing. No allow marker counts.
// Options.Keep and Options.JSONL mean what they mean to JSON; Seed is not used.
//
// It proves how the values are written, not where they are from: a real amount
// of three significant digits or a one-word name in a kept field passes.
//
// What is not accepted is a *Refusal that lists the paths of the fields (or a
// line of the data), at most 20. A key that looks like data, is a refused value
// or holds one, however short, is named by its position. Another error, such as
// of syntax, is a plain one. No error holds a value of the data.
//
// It is stable: the interface is only added to.
func Check(data []byte, opt Options) error {
	doc, err := parseDocument(data, opt.JSONL)
	if err != nil {
		return err
	}
	if err := keepFields(doc.roots, opt.Keep); err != nil {
		return err
	}
	j, err := newJudge(opt.Scanner)
	if err != nil {
		return err
	}
	for _, root := range doc.roots {
		j.walk(root)
	}
	problems := j.problems
	if len(problems) == 0 {
		// What no key or value holds alone can still be in the data.
		for _, f := range j.rules.ScanText("data", string(data)) {
			problems = append(problems, problem{at: &node{line: f.Line}})
		}
	}
	return refuse(problems, func(p problem) string {
		if p.at.parent == nil && p.at.kind == 0 {
			return fmt.Sprintf("line %d", p.at.line)
		}
		return p.at.path(j.hides)
	})
}

// judge collects what Check refuses in the values and keys of a document.
type judge struct {
	rules    *privguard.Scanner // of the caller, or the built-in ones
	keys     *keyJudge
	problems []problem
	refused  []*node // the strings and numbers that did not pass
}

func newJudge(caller *privguard.Scanner) (*judge, error) {
	keys, err := newKeyJudge()
	if err != nil {
		return nil, err
	}
	j := &judge{rules: keys.rules, keys: keys}
	if caller != nil {
		j.rules = caller.Strict()
		keys.caller = j.rules
	}
	return j, nil
}

// walk judges n and all below it. Keys are judged in kept subtrees too: they
// are as much of the data as the values are.
func (j *judge) walk(n *node) {
	refused := (n.kind == '"' || n.kind == '0') && !j.passes(n)
	if refused {
		j.refused = append(j.refused, n)
	}
	if refused || n.parent != nil && n.parent.kind == '{' && j.keys.dataLike(n.name) {
		j.problems = append(j.problems, problem{at: n})
	}
	for _, kid := range n.kids {
		j.walk(kid)
	}
}

// passes judges a string or a number. A kept one is held to more than JSON,
// which keeps what its caller names: Check may be all that stands between the
// data and the public.
func (j *judge) passes(n *node) bool {
	if !n.kept {
		return n.looksFake()
	}
	value := n.value()
	return n.kind == '"' && keptRE.MatchString(value) && len(j.rules.ScanText("value", value)) == 0
}

// hides reports whether a path must not show the key: it looks like data, or a
// refused value is in it. Unlike in the self-check no value is too short: a
// name may have two characters.
func (j *judge) hides(key string) bool {
	if j.keys.dataLike(key) {
		return true
	}
	numbers := map[number]bool{}
	for value := range numbersIn(key) {
		numbers[value] = true
	}
	for _, n := range j.refused {
		text := n.value()
		if value, ok := n.number(); ok {
			if numbers[value] {
				return true
			}
			text = strings.TrimLeft(text, "+-")
		}
		if text != "" && strings.Contains(key, text) {
			return true
		}
	}
	return false
}
