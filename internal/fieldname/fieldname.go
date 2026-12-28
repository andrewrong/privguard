// Package fieldname reads what the name of a field says about its value.
package fieldname

import (
	"slices"
	"strings"
	"unicode"
)

// idWords end the names of the fields that hold account and order numbers.
var idWords = []string{"id", "account", "acct", "order", "no", "number", "ref"}

// IsID reports whether the field holds an account or order number: the last
// word of its name says so.
func IsID(name string) bool {
	return slices.Contains(idWords, strings.ToLower(lastWord(name)))
}

// lastWord is the last word of a field name written in any case style:
// "accountId", "account_id", "account.ID" and "account id 2" all end in "id".
func lastWord(name string) string {
	runes := []rune(strings.TrimRightFunc(name, func(r rune) bool { return !unicode.IsLetter(r) }))
	start := len(runes)
	for start > 0 && unicode.IsLower(runes[start-1]) {
		start--
	}
	if start == len(runes) { // no lower case at the end: "ID"
		for start > 0 && unicode.IsUpper(runes[start-1]) {
			start--
		}
	} else if start > 0 && unicode.IsUpper(runes[start-1]) {
		start--
	}
	return string(runes[start:])
}
