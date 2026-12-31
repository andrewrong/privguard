package exam

import (
	"slices"
	"strings"
	"testing"
)

// A program that again lets an allowed address hide the private one behind it,
// or digits hide a phone number, misses a hit that the exam expects.
//
// covers: A7
func TestExamCatchesSwallowedNeighbour(t *testing.T) {
	set := embedded(t)
	// asked: a public text case expects one hit of kind on a line that holds
	// all the parts.
	asked := func(kind string, parts ...string) bool {
		return anyCase(set, opText, func(c Case) bool {
			return slices.ContainsFunc(c.Want, func(h Hit) bool {
				return h.Kind == kind && !h.Warn && h.Count < 2 && h.Line > 0 &&
					!slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(string(c.Lines[h.Line-1]), p) })
			})
		})
	}
	loop, private := "127.0.0.1", "10."+"0."
	for name, sep := range map[string]string{
		"space": " ", "comma": ",", "semicolon": ";", "slash": "/", "hyphen": "-",
		"tab": "\t", "pipe": "|", "equals": "=", "quote": `"`,
		"port": ":", "address and port": ":8080:",
	} {
		if !asked("ipv4", loop+sep+private) {
			t.Errorf("%s: no case with a private address behind an allowed one", name)
		}
	}
	if !asked("ipv4", loop+" 192.0.2.10 "+loop+" "+private) {
		t.Error("no case with a private address behind three allowed ones")
	}
	if !asked("ipv4", "NO_PROXY=", ","+loop+","+private) {
		t.Error("no case with a NO_PROXY list")
	}
	if !asked("ipv4", loop+"\t"+private, "\tzq") {
		t.Error("no case with a line of a hosts file")
	}
	if !asked("phone", "150 "+"139") {
		t.Error("no case with a phone number behind digits that start like one")
	}
	noProblems(t)
}
