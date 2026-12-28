package fake

import (
	"fmt"
	"regexp"

	"github.com/andrewrong/privguard"
)

// keyJudge tells the keys that are data (a number, an address) from the names
// of fields.
type keyJudge struct {
	rules *privguard.Scanner
	// caller has the rules and words of the caller of Check; nil: none.
	caller *privguard.Scanner
	known  map[string]bool // the answer for each key judged so far
}

func newKeyJudge() (*keyJudge, error) {
	rules, err := privguard.New(privguard.Config{NoMarkers: true})
	if err != nil {
		return nil, fmt.Errorf("load the rules: %w", err)
	}
	return &keyJudge{rules: rules, known: map[string]bool{}}, nil
}

var longDigitsRE = regexp.MustCompile(`\p{Nd}{4}`)

func (k *keyJudge) dataLike(key string) bool {
	answer, ok := k.known[key]
	if !ok {
		answer = longDigitsRE.MatchString(key) || len(k.rules.ScanText("key", key)) > 0 ||
			k.caller != nil && len(k.caller.ScanText("key", key)) > 0
		k.known[key] = answer
	}
	return answer
}

// find returns the fields below n that are not kept and whose key looks like
// data.
func (k *keyJudge) find(n *node, found []problem) []problem {
	for _, kid := range n.kids {
		if kid.kept {
			continue
		}
		if k.dataLike(kid.name) {
			found = append(found, problem{at: kid})
		}
		found = k.find(kid, found)
	}
	return found
}
