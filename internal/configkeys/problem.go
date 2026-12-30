package configkeys

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// known are the keys of config.toml.
var known = []string{
	"version",
	"repo", "repo.name", "repo.path", "repo.visibility", "repo.types", "repo.review", "repo.require_terms",
	"repo.approved_image", "repo.approved_image.path", "repo.approved_image.sha256",
	"vault", "vault.name", "vault.command", "vault.timeout_seconds", "vault.max_age_days",
	"review", "review.command", "review.timeout_seconds", "review.max_prompt_bytes",
	"review.max_calls", "review.context_lines",
	"doctor", "doctor.roots", "doctor.exclude",
}

// typeError is the start of what the decoder says about a value of a wrong type.
var typeError = regexp.MustCompile(`^toml: (?:line (\d+) )?\(last key "([^"\\]*)"\): `)

// Problem is what may be said about an error of the TOML decoder: the line if
// it is known, the kind of the problem and the key if it is one of the format.
// The text of the decoder is never passed on, since it quotes the file.
func Problem(err error) string {
	kind, line, key := "a value of the wrong type", "", ""
	var syntax toml.ParseError
	if errors.As(err, &syntax) {
		kind, key = "syntax error", syntax.LastKey
		// Only the message tells a number out of range from other errors.
		if strings.Contains(syntax.Message, " is out of range for ") || strings.Contains(syntax.Message, " is out of the safe ") {
			kind = "number out of range"
		}
		if syntax.Position.Line > 0 {
			line = fmt.Sprint(syntax.Position.Line)
		}
	} else if m := typeError.FindStringSubmatch(err.Error()); m != nil {
		line, key = m[1], m[2]
		// The decoder has one line for a key of a list, that of its last entry.
		if strings.HasPrefix(key, "repo.") || strings.HasPrefix(key, "vault.") {
			line = ""
		}
	}
	if line != "" {
		kind = "line " + line + ": " + kind
	}
	if slices.Contains(known, key) {
		kind += " (key " + key + ")"
	}
	return kind
}
