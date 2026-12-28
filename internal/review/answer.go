package review

import (
	"encoding/json/v2"
	"errors"
	"fmt"
)

// reasons is what privguard says for each code of an answer. The model's own
// words are never repeated.
var reasons = map[string]string{
	"person":     "may name a person",
	"account":    "may hold an account or another number that identifies someone",
	"amount":     "may hold a real amount of money or a holding",
	"contact":    "may hold a way to contact someone",
	"address":    "may hold an address or a host",
	"internal":   "may hold an internal name",
	"credential": "may hold a credential",
	"other":      "may hold other private data",
}

// Why an answer of the model is bad.
var (
	errUnusable = errors.New("the answer cannot be used")
	errEntry    = errors.New("the answer has a finding that cannot be used")
)

// suspicion is a line of a batch that the model names.
type suspicion struct {
	row
	code string
}

// parseAnswer reads the answer of the model about b. Other members than the
// known ones are ignored: they may hold free text. With an error the answer is
// bad; the findings that are valid all the same are returned with it. No error
// repeats the answer.
func (b Batch) parseAnswer(data []byte) ([]suspicion, error) {
	var answer struct {
		Findings *[]struct {
			Block int    `json:"block"`
			Line  int    `json:"line"`
			Code  string `json:"code"`
		} `json:"findings"`
	}
	if json.Unmarshal(data, &answer) != nil {
		return nil, fmt.Errorf("%w: it is not the JSON object that was asked for", errUnusable)
	}
	if answer.Findings == nil {
		return nil, fmt.Errorf("%w: it has no findings list", errUnusable)
	}
	type place struct{ block, line int }
	given := map[place]row{}
	for _, r := range b.rows {
		if r.line != nil {
			given[place{r.block.Number, r.line.Number}] = r
		}
	}
	var out []suspicion
	var bad error
	for _, f := range *answer.Findings {
		r, ok := given[place{f.Block, f.Line}]
		switch {
		case reasons[f.Code] == "":
			bad = fmt.Errorf("%w: unknown code", errEntry)
		case !ok:
			bad = fmt.Errorf("%w: it names a block or a line that was not in the prompt", errEntry)
		case !r.context: // context was not asked about: no finding, no mistake
			out = append(out, suspicion{r, f.Code})
		}
	}
	return out, bad
}
