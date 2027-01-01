package privguard

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // the names are known on a machine without time zone data too
	"unicode"
	"unicode/utf8"
)

// A time zone name such as code writes it holds a continent and a city, which
// are words a words list may well have. A hit of such a word that lies within
// a whole name of the time zone database, and is less than the name, is none.

// zoneShapeRE is what a name looks like: two or three parts.
var zoneShapeRE = regexp.MustCompile(`^[A-Z][A-Za-z0-9_+-]*(?:/[A-Z][A-Za-z0-9_+-]*){1,2}$`)

// maxZoneName is more than the longest name of the database has.
const maxZoneName = 64

// zoneDir stands before a name in the path of its file.
const zoneDir = "zoneinfo/"

// zoneNames tells which names are of the time zone database, and remembers
// it: one is shared by the scanners of a check. It is used by several
// goroutines at once.
type zoneNames struct {
	lookup func(name string) bool
	known  sync.Map // name -> func() bool, which looks up once
}

// has is lookup, asked once for each name.
func (z *zoneNames) has(name string) bool {
	ask, _ := z.known.LoadOrStore(name, sync.OnceValue(func() bool { return z.lookup(name) }))
	return ask.(func() bool)()
}

func newZoneNames() *zoneNames { return &zoneNames{lookup: isZoneName} }

// isZoneName reports whether name is one of the database, as it is written.
func isZoneName(name string) bool {
	if _, err := time.LoadLocation(name); err != nil {
		return false
	}
	// LoadLocation reads the files of the system first, and where the file
	// system ignores case it finds a name written in any case.
	for _, dir := range []string{os.Getenv("ZONEINFO"), "/usr/share/zoneinfo", "/usr/share/lib/zoneinfo",
		"/usr/lib/locale/TZ", "/etc/zoneinfo"} {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return spelledAsFile(dir, name)
		}
	}
	return true // from the data built in, where case counts
}

// spelledAsFile reports whether the files under dir have the parts of name in
// the case they are written in.
func spelledAsFile(dir, name string) bool {
	for _, part := range strings.Split(name, "/") {
		entries, err := os.ReadDir(dir)
		if err != nil || !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == part }) {
			return false
		}
		dir = filepath.Join(dir, part)
	}
	return true
}

// zoneByte reports a byte a name, or a path it ends, may be written with.
func zoneByte(c byte) bool {
	return c == '-' || c == '_' || c == '/' || c == '+' ||
		'0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// within builds for line the test of whether [s,e) lies within a time zone
// name and is not all of it. The spans come in the order of the line, so each
// run of bytes is read once.
func (z *zoneNames) within(line string) func(s, e int) bool {
	var from, to int // the run of zoneByte read last
	var start, end int
	var found bool // the run holds the name line[start:end]
	return func(s, e int) bool {
		for i := s; i < e; i++ {
			if !zoneByte(line[i]) {
				return false
			}
		}
		if s < from || e > to {
			from, to = s, e
			for from > 0 && zoneByte(line[from-1]) {
				from--
			}
			for to < len(line) && zoneByte(line[to]) {
				to++
			}
			start, end, found = z.name(line, from, to)
		}
		return found && start <= s && e <= end && e-s < end-start
	}
}

// name is the time zone name the run line[from:to] holds: the whole of it, or
// what follows a directory "zoneinfo".
func (z *zoneNames) name(line string, from, to int) (int, int, bool) {
	run := line[from:to]
	if i := strings.LastIndex(run, zoneDir); i == 0 || i > 0 && run[i-1] == '/' {
		from += i + len(zoneDir)
	} else {
		for from < to && line[from] == '+' { // an added line of a diff
			from++
		}
		if joinedBefore(line[:from]) {
			return 0, 0, false
		}
	}
	if to-from > maxZoneName || joinedAfter(line[to:]) || !zoneShapeRE.MatchString(line[from:to]) {
		return 0, 0, false
	}
	return from, to, z.has(strings.Clone(line[from:to]))
}

// joins reports a letter or digit that a name beside it goes on with; Chinese
// and the like stand beside a name without a space.
func joins(r rune) bool { return (unicode.IsLetter(r) || unicode.IsDigit(r)) && !cjk(r) }

// joinedBefore reports that what is before a name goes on into it.
func joinedBefore(before string) bool {
	r, n := utf8.DecodeLastRuneInString(before)
	if r == '.' {
		r, _ = utf8.DecodeLastRuneInString(before[:len(before)-n])
		return unicode.IsLetter(r) && !cjk(r)
	}
	return joins(r)
}

// joinedAfter reports that a name goes on into what is behind it.
func joinedAfter(after string) bool {
	r, n := utf8.DecodeRuneInString(after)
	if r == '.' {
		r, _ = utf8.DecodeRuneInString(after[n:])
		return unicode.IsLetter(r) && !cjk(r)
	}
	return joins(r)
}
