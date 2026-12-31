package privguard

import (
	"strings"
)

// What the inline allow markers of a line exempt.

// unregistered is refused, the findings of a line without its gitleaks:allow,
// with those marked that the marker would have exempted, and what exempt, the
// findings with the marker, holds beyond them.
func unregistered(refused, exempt []Finding) []Finding {
	held := map[Finding]int{}
	for _, f := range exempt {
		held[f]++
	}
	for i, f := range refused {
		if held[f] > 0 {
			held[f]--
			continue
		}
		refused[i].unregistered = true
	}
	// What is left over: a match that has its own finding only under the
	// marker, being part of a longer match without it.
	for _, f := range exempt {
		if held[f] > 0 {
			held[f]--
			refused = append(refused, f)
		}
	}
	return refused
}

// marks are the inline markers of a line that count.
type marks struct{ reason, gitleaks bool }

func (m marks) any() bool { return m.reason || m.gitleaks }

func (sc *Scanner) marks(line string) marks {
	if sc.noMarks {
		return marks{}
	}
	m := allowMarker.FindStringSubmatch(line)
	return marks{reason: m != nil && sc.reasons[m[1]], gitleaks: strings.Contains(line, gitleaksAllow)}
}

// exempts reports whether a marker or a fingerprint exempts h, a merged match
// of line.
func (sc *Scanner) exempts(line string, h hit, m marks) bool {
	return m.reason && !h.secret ||
		m.gitleaks && h.secret && !h.own ||
		sc.printed(line, h)
}

// printed reports whether a fingerprint exempts h, a merged match of line.
func (sc *Scanner) printed(line string, h hit) bool {
	return h.secret && sc.prints[h.kind+":"+Fingerprint(line[h.s:h.e])]
}

// passes reports whether h, a match of line that is merged into g, is exempt.
// It is when g is, except a local path: gitleaks:allow alone, without a
// registered reason, passes none, whatever it overlaps.
func (sc *Scanner) passes(line string, g, h hit, m marks) bool {
	return sc.exempts(line, g, m) && (h.kind != pathKind || !m.gitleaks || m.reason || sc.printed(line, g))
}
