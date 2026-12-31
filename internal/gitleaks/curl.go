package gitleaks

import (
	"io"
	"regexp"
	"strings"
)

// curlUser is the flag that takes a user and a password, written alone or at
// the end of short flags that take no value (-sSu).
const curlUser = `(?:-[#0-46aBfgGiIjJklLMnNOpqRsSvVZ]*?u|--user)`

// The vendored curl password rule runs from "curl" to the last -u of a line, so
// it finds one password each time it reads the line. It is read in two halves
// here: the command once, then what follows each -u from that -u on. More is
// read as part of a password without quotes than in the vendored file, more
// ends one, and a password may stand in quotes a JSON string escapes.
const curlRegex = `^[ \t\n\r]` + curlUser + `(?:=|[ \t]{0,5})(` +
	`"(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|` +
	`\\"([^:"\\]{3,}:[^"\\]{3,})\\"|` +
	`((?:"[^"]{3,}"|'[^']{3,}'|[\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[\w${}@.!%^*+=?~:/\[\]-]+)))` +
	`(?:\s|\z|[;|&)<>,\\#"'\x60])`

var (
	curlCommand = regexp.MustCompile(`\bcurl\b`)
	curlFlag    = regexp.MustCompile(`[ \t\n\r]` + curlUser)
)

// curlPrefix stands for the command before a line that goes on one.
const curlPrefix = "curl "

// GoesOnCurl reports whether the line after line goes on a curl command: line
// ends with a backslash that is not escaped, and holds the command or goes on
// one itself (open).
func GoesOnCurl(line string, open bool) bool {
	line = strings.TrimSuffix(line, "\r")
	backslashes := len(line) - len(strings.TrimRight(line, `\`))
	return backslashes%2 == 1 && (open || curlCommand.MatchString(line))
}

// curlSubmatches are the matches of the curl password rule in line. Every text
// that is searched is read through read, and only as far as a match can go.
func (r *glRule) curlSubmatches(line string, read func(string) io.RuneReader) [][]int {
	command := curlCommand.FindReaderIndex(read(line))
	if command == nil {
		return nil
	}
	var out [][]int
	for from := command[1]; ; {
		flag := curlFlag.FindReaderIndex(read(line[from:]))
		if flag == nil {
			return out
		}
		at := from + flag[0]
		from += flag[1]
		m := r.re.FindReaderSubmatchIndex(read(line[at:]))
		for i := range m {
			if m[i] >= 0 {
				m[i] += at
			}
		}
		if m != nil {
			out = append(out, m)
		}
	}
}
