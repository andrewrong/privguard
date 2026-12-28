package fake

// Conforms reports whether input, a JSON document or with jsonl one value on
// each line, could be what JSON wrote with the fields keep kept: every value
// outside them has the form of a fake and no key outside them looks like data.
// kept are the names of keep that are fields of the document. A short number
// cannot be told from a real one and passes.
func Conforms(input []byte, jsonl bool, keep []string) (kept []string, ok bool) {
	doc, err := parseDocument(input, jsonl)
	if err != nil {
		return nil, false
	}
	found := map[string]bool{}
	for _, name := range keep {
		found[name] = false
	}
	for _, root := range doc.roots {
		root.keep(found)
	}
	keys, err := newKeyJudge()
	if err != nil {
		return nil, false // without the rules nothing is vouched for
	}
	for _, root := range doc.roots {
		if len(keys.find(root, nil)) > 0 || len(unreplaced(root, nil)) > 0 {
			return nil, false
		}
	}
	for _, name := range keep {
		if found[name] {
			kept = append(kept, name)
			found[name] = false // once
		}
	}
	return kept, true
}
