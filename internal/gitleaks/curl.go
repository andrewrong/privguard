package gitleaks

import (
	"io"
	"regexp"
)

// The vendored curl password rule runs from "curl" to the last -u of a line, so
// it finds one password each time it reads the line. It is read in two halves
// here: the command once, then what follows each -u from that -u on.
const curlRegex = `^[ \t\n\r](?:-u|--user)(?:=|[ \t]{0,5})("(:[^"]{3,}|[^:"]{3,}:|[^:"]{3,}:[^"]{3,})"|'([^:']{3,}:[^']{3,})'|((?:"[^"]{3,}"|'[^']{3,}'|[\w$@.-]+):(?:"[^"]{3,}"|'[^']{3,}'|[\w${}@.-]+)))(?:\s|\z|[;|&)])`

var (
	curlCommand = regexp.MustCompile(`\bcurl\b`)
	curlFlag    = regexp.MustCompile(`[ \t\n\r](?:-u|--user)`)
)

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
