package privguard

import (
	"bytes"
	"path"
	"strings"
)

// A binary asset is not read as text, but what it holds is published all the
// same. Its raw bytes are searched for what is unlikely to turn up by chance:
// secrets, the longer words of the owner's list and the values of the vault.
// The identity rules that judge a shape (addresses, numbers, paths) would match
// the noise of compressed data.

// The shortest words looked for in raw bytes: shorter ones turn up in
// compressed data by chance.
const (
	minRawDigits = 6 // of a numeric word
	minRawBytes  = 4 // of any other word: four letters, two Chinese characters
)

// longWord reports whether word is looked for in raw bytes. A vault holds no
// value of fewer than minRawDigits digits, so its values need no such check.
func longWord(word string) bool {
	if m := numericWordRE.FindStringSubmatch(word); m != nil {
		return len(digitsOf(m[1]+m[2])) >= minRawDigits
	}
	return len(word) >= minRawBytes
}

// searchedRaw reports whether name is a binary asset whose raw bytes are
// searched. A program under such a name, and a file over MaxFileBytes, are
// refused without being read.
func searchedRaw(name string, content []byte) bool {
	return binaryAsset(strings.ToLower(path.Ext(name))) && len(content) <= MaxFileBytes &&
		isBinary(content) && !isProgram(content)
}

// scanAsset searches the raw bytes of the binary asset at path, reported as
// name. No inline marker counts there.
//
// Most secret rules want a quote, a space, ";" or the end of the line after a
// token, and an asset ends its text with any byte. So the secrets are searched
// a second time with those bytes read as spaces. The first reading is for the
// words, the values and a password that is not ASCII.
func (sc *Scanner) scanAsset(path, name string, content []byte) []Finding {
	raw := *sc
	raw.noMarks, raw.rules = true, nil
	secrets := raw
	secrets.vault = nil
	for _, r := range sc.rules {
		if r.secret {
			secrets.rules = append(secrets.rules, r)
		}
		if r.secret || r.long {
			raw.rules = append(raw.rules, r)
		}
	}
	found := raw.scanText(path, name, string(content))
	return addNew(found, secrets.scanText(path, name, spaced(content)))
}

// spaced is content with every byte that is not printable ASCII, a tab or a
// line end read as a space. Lines stay as they are.
func spaced(content []byte) string {
	out := bytes.Clone(content)
	for i, c := range out {
		if (c < ' ' && c != '\t' && c != '\n' && c != '\r') || c > '~' {
			out[i] = ' '
		}
	}
	return string(out)
}

// addNew appends to found the findings of again that it does not hold yet, as
// often as again has them beyond that.
func addNew(found, again []Finding) []Finding {
	held := map[Finding]int{}
	for _, f := range found {
		held[f]++
	}
	for _, f := range again {
		if held[f] > 0 {
			held[f]--
			continue
		}
		found = append(found, f)
	}
	return found
}
