package privguard

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// What the unquoted password rule takes for no password written out, besides
// what unquoted.go says. Each form has to be the whole value.

// wholeValueRE matches encrypted content, a reference to a value kept elsewhere
// and a placeholder.
var wholeValueRE = regexp.MustCompile(`^(?:` +
	// Encrypted content, closed by the bracket that ends the value.
	`ENC\[[^\[\]]*\]|ENC\([^()]*\)|` +
	// References.
	`(?:os\.environ/|process\.env\.|secrets\.)\w+|ENV\[\w+\]|env\(\w+\)|\$__file\{[^{}]+\}|` +
	`vault:[\w./#-]*/[\w./#-]*|` +
	// An ARN: partition, service, region, account and resource.
	`arn:[a-z-]+:[a-z0-9-]+:[a-z0-9-]*:(?:[0-9]{12}|aws)?:[\w./:+=@*-]+|` +
	// Placeholders.
	`\[\[\w+\]\]|\(\(\w+\)\)|@\w+@|@@\w+@@|__\w+__|[A-Z]+(?:_[A-Z]+)+` +
	`)$`)

// resourceRE matches the name of a resource, as a key for a secret or a token
// names one: lower-case words joined by hyphens, with numbers only as parts of
// their own of at most 3 digits, "v" before them or not.
var resourceRE = regexp.MustCompile(`^[a-z]+(?:-(?:[a-z]+|v?[0-9]{1,3}))+$`)

// inCatalog reports that a directory of the path name holds translations.
func inCatalog(name string) bool {
	return slices.ContainsFunc(strings.Split(strings.ToLower(path.Dir(name)), "/"), func(dir string) bool {
		switch dir {
		case "locale", "locales", "i18n", "l10n", "lang", "langs", "translations":
			return true
		}
		return false
	})
}

// onlyLetters reports a value made of letters of any script, with the marks
// some of them are written with.
func onlyLetters(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsMark(r) })
}

// interfaceName reports the name of a piece of an interface, such as
// "PasswordInput": letters only, "password" one of its words.
func interfaceName(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }) &&
		slices.ContainsFunc(identWords(v), func(w string) bool { return strings.EqualFold(w, "password") })
}
