package review

import (
	"encoding/json/v2"
	"errors"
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

// suspicion is a line of a batch that the model names.
type suspicion struct {
	row
	code string
}

// parseAnswer reads the answer of the model about b. Other members than the
// known ones are ignored: they may hold free text. No error repeats the answer.
func (b Batch) parseAnswer(data []byte) ([]suspicion, error) {
	var answer struct {
		Findings *[]struct {
			Block int    `json:"block"`
			Line  int    `json:"line"`
			Code  string `json:"code"`
		} `json:"findings"`
	}
	if json.Unmarshal(data, &answer) != nil {
		return nil, errors.New("the answer is not the JSON object that was asked for")
	}
	if answer.Findings == nil {
		return nil, errors.New("the answer has no findings list")
	}
	type place struct{ block, line int }
	given := map[place]row{}
	for _, r := range b.rows {
		if r.line != nil {
			given[place{r.block.Number, r.line.Number}] = r
		}
	}
	var out []suspicion
	for _, f := range *answer.Findings {
		if reasons[f.Code] == "" {
			return nil, errors.New("the answer has an unknown code")
		}
		r, ok := given[place{f.Block, f.Line}]
		if !ok {
			return nil, errors.New("the answer names a block or a line that was not in the prompt")
		}
		if r.context { // not asked about: no finding, and no mistake either
			continue
		}
		out = append(out, suspicion{r, f.Code})
	}
	return out, nil
}
