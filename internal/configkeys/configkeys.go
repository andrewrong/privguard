// Package configkeys holds what both readers of config.toml say about the
// writing of its keys and about a file that cannot be decoded.
package configkeys

import (
	"slices"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
)

// Miscased are the keys that are not written in the case of the format, all of
// whose keys are in lower case. The TOML decoder ignores case, so it takes such
// a key for the one it resembles and does not count it as unknown.
func Miscased(meta toml.MetaData) []toml.Key {
	return slices.DeleteFunc(slices.Clone(meta.Keys()), func(k toml.Key) bool {
		return !strings.ContainsFunc(strings.Join(k, "."), func(r rune) bool {
			// U+017F, the long s, is a lower case letter that folds to "s".
			return unicode.IsUpper(r) || r == '\u017f'
		})
	})
}
