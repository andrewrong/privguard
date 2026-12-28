package fake

import (
	"fmt"
	"index/suffixarray"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/andrewrong/privguard/internal/fieldname"
)

// The self-check looks for the real values that were not kept in the document
// about to be written. A leaf that was replaced must have the exact form of a
// fake, which has no room for a real value; a kept leaf is searched.

const (
	minContained = 6 // characters from which a string is searched inside a text
	minNamed     = 4 // characters from which a string hides a key that holds it
	minDigits    = 4 // significant digits from which a number is searched
	maxProblems  = 20
)

// Refusal says why there is no output: one line per problem, each naming the
// fields and never a value. Get it from an error with errors.As.
//
// It is stable: the interface is only added to.
type Refusal struct{ Problems []string }

// Error is the problems, one on each line.
func (r *Refusal) Error() string { return strings.Join(r.Problems, "\n") }

// problem is a place that stops the output and, for a value, the field it is
// from.
type problem struct{ at, from *node }

// refuse turns problems into an error, with the text of the first ones.
func (c *checker) refuse(problems []problem, describe func(problem) string) error {
	if len(problems) == 0 {
		return nil
	}
	r := &Refusal{}
	for _, p := range problems[:min(len(problems), maxProblems)] {
		r.Problems = append(r.Problems, describe(p))
	}
	if more := len(problems) - maxProblems; more > 0 {
		r.Problems = append(r.Problems, fmt.Sprintf("and %d more", more))
	}
	return r
}

// secret is a real value that must not be in the output, and the first field
// that holds it.
type secret struct {
	at      *node
	text    string // a string value
	number  number // without the sign
	numeric bool
}

// checker knows the real values of a document.
type checker struct {
	secrets []secret // one of each, in document order
	kept    []*node  // the leaves that stay
	keys    *keyJudge
}

// newChecker collects the values of the document; call it before they are
// replaced.
func newChecker(roots []*node) (*checker, error) {
	keys, err := newKeyJudge()
	if err != nil {
		return nil, err
	}
	c := &checker{keys: keys}
	seen := map[secret]bool{}
	for _, root := range roots {
		c.collect(root, seen)
	}
	return c, nil
}

// checkKeys refuses keys that look like data: they would be written as is.
func (c *checker) checkKeys(roots []*node) error {
	var found []problem
	for _, root := range roots {
		found = c.keys.find(root, found)
	}
	return c.refuse(found, func(p problem) string {
		return c.path(p.at) + ": the key itself looks like data"
	})
}

func (c *checker) collect(n *node, seen map[secret]bool) {
	for _, kid := range n.kids {
		c.collect(kid, seen)
	}
	if n.kind != '"' && n.kind != '0' {
		return
	}
	if n.kept {
		c.kept = append(c.kept, n)
		return
	}
	var s secret
	if n.kind == '"' {
		s.text = unquote(n.raw)
	}
	s.number, s.numeric = n.number()
	if !seen[s] {
		seen[s] = true
		s.at = n
		c.secrets = append(c.secrets, s)
	}
}

// value is the text of a leaf: of a string without its quotes.
func (n *node) value() string {
	if n.kind == '"' {
		return unquote(n.raw)
	}
	return string(n.raw)
}

// number is the number a leaf is, without its sign.
func (n *node) number() (number, bool) {
	text := n.value()
	if n.kind != '0' && !numberRE.MatchString(text) {
		return number{}, false
	}
	value := parseNumber(text)
	value.negative = false
	return value, true
}

// check judges the document after its values were replaced.
func (c *checker) check(roots []*node) error {
	var problems []problem
	for _, root := range roots {
		problems = unreplaced(root, problems)
	}
	texts, numbers := c.findTexts(), c.findNumbers()
	for _, s := range c.secrets {
		at := texts[s.text]
		if at == nil && s.numeric {
			at = numbers[s.number]
		}
		if at != nil {
			problems = append(problems, problem{at: at, from: s.at})
		}
	}
	return c.refuse(problems, func(p problem) string {
		return fmt.Sprintf("%s still holds the value of %s", c.path(p.at), c.path(p.from))
	})
}

// unreplaced adds a problem for each leaf that is neither kept nor a fake.
func unreplaced(n *node, problems []problem) []problem {
	if n.kept {
		return problems
	}
	for _, kid := range n.kids {
		problems = unreplaced(kid, problems)
	}
	if (n.kind == '"' || n.kind == '0') && !n.looksFake() {
		problems = append(problems, problem{at: n, from: n})
	}
	return problems
}

// serialForm is what serial writes: the input holds too few values for more
// than one digit over the six.
const serialForm = `[1-9]\d{5,6}`

var fakeRE = regexp.MustCompile(`^(?:(?:` + codeStart + `|` + linkStart + `)` + serialForm + `|` +
	textStart + serialForm + `(?:` + passwordEnd + `)?|` + mailStart + serialForm + mailEnd + `|` +
	`(?:192\.0\.2|198\.51\.100|203\.0\.113)\.(?:25[0-4]|2[0-4]\d|1\d\d|[1-9]?\d)|2001:db8:[0-9a-f:]+|` + fakePhone + `)$`)

// numericIDRE is the form of the fake of a numeric ID (see firstID).
var numericIDRE = regexp.MustCompile(`^99\d{7}$`)

func (n *node) looksFake() bool {
	value := n.value()
	isID := fieldname.IsID(n.field())
	if n.kind == '0' {
		if isID {
			return numericIDRE.MatchString(value)
		}
		return n.short()
	}
	if value == "" || fakeRE.MatchString(value) || anyFixedDate(value) == value {
		return true
	}
	// A string of an account number or a password never becomes a number.
	return !isID && !passwordRE.MatchString(n.field()) && n.short()
}

// short reports whether the leaf is a number as short as a fake one.
func (n *node) short() bool {
	number, ok := n.number()
	return ok && len(number.digits) <= 3
}

// findTexts returns the kept leaf that holds each long enough string. A value
// some kept leaf is equal to was released with it.
func (c *checker) findTexts() map[string]*node {
	var joined []byte // the kept leaves, separated by a byte no text holds
	var ends []int
	released := map[string]bool{}
	for _, n := range c.kept {
		released[n.value()] = true
		joined = append(append(joined, n.value()...), 0xff)
		ends = append(ends, len(joined))
	}
	index := suffixarray.New(joined)
	found := map[string]*node{}
	for _, s := range c.secrets {
		if released[s.text] || utf8.RuneCountInString(s.text) < minContained {
			continue
		}
		if at := index.Lookup([]byte(s.text), 1); len(at) > 0 {
			found[s.text] = c.kept[sort.SearchInts(ends, at[0]+1)]
		}
	}
	return found
}

// findNumbers returns the kept leaf whose text holds each long enough number,
// however it is written. A number some kept leaf is was released with it.
func (c *checker) findNumbers() map[number]*node {
	wanted := map[number]bool{}
	for _, s := range c.secrets {
		if s.numeric && len(s.number.digits) >= minDigits {
			wanted[s.number] = true
		}
	}
	var texts []*node
	for _, n := range c.kept {
		if released, ok := n.number(); ok {
			delete(wanted, released)
		} else {
			texts = append(texts, n)
		}
	}
	found := map[number]*node{}
	if len(wanted) == 0 {
		return found
	}
	for _, n := range texts {
		for value := range numbersIn(n.value()) {
			if wanted[value] && found[value] == nil {
				found[value] = n
			}
		}
	}
	return found
}

// path names a leaf from the root "$", of JSONL after its line. A key that looks like data, or holds a
// value that was not kept, is named by its position among the keys.
func (c *checker) path(n *node) string {
	if n.parent == nil {
		if n.line > 0 {
			return fmt.Sprintf("line %d: $", n.line)
		}
		return "$"
	}
	up := c.path(n.parent)
	switch {
	case n.parent.kind == '[':
		return fmt.Sprintf("%s[%d]", up, n.pos)
	case c.hides(n.name):
		return fmt.Sprintf("%s.<key %d>", up, n.pos+1)
	case plainKeyRE.MatchString(n.name):
		return up + "." + n.name
	}
	return fmt.Sprintf("%s[%q]", up, n.name)
}

var plainKeyRE = regexp.MustCompile(`^[\p{L}_$@][\p{L}\p{N}_$@-]*$`)

func (c *checker) hides(key string) bool {
	if c.keys.dataLike(key) {
		return true
	}
	numbers := map[number]bool{}
	for value := range numbersIn(key) {
		numbers[value] = true
	}
	for _, s := range c.secrets {
		if utf8.RuneCountInString(s.text) >= minNamed && strings.Contains(key, s.text) {
			return true
		}
		if s.numeric && len(s.number.digits) >= minDigits && numbers[s.number] {
			return true
		}
	}
	return false
}
