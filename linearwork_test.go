package privguard

import (
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/internal/lookalike"
)

// countingFinder finds value where no letter or digit stands before it, and
// counts the bytes it was given to read.
type countingFinder struct {
	value string
	bytes *int
}

func (f countingFinder) FindValues(line string) [][2]int {
	*f.bytes += len(line)
	var out [][2]int
	for from := 0; ; {
		i := strings.Index(line[from:], f.value)
		if i < 0 {
			return out
		}
		s := from + i
		from = s + len(f.value)
		if s == 0 || !isAlnum(line[s-1]) {
			out = append(out, [2]int{s, from})
		}
	}
}

// The work is the bytes read, not the time they take: a long line full of
// escapes is read a fixed number of times.
//
// covers: A7
func TestEscapeReadingLinearWork(t *testing.T) {
	t.Parallel()
	value := j("86421", "357")
	work := func(times int) int {
		read := 0
		sc, err := New(Config{Vault: countingFinder{value: value, bytes: &read}})
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Repeat("%20"+value+`\n`, times)
		if got := strings.Count(sc.Redact(line), "[redacted:real-data]"); got != times {
			t.Fatalf("%d of %d values are masked", got, times)
		}
		if read > 2*len(line) {
			t.Errorf("%d bytes read of a line of %d", read, len(line))
		}
		return read
	}
	small, large := work(500), work(1000)
	if small == 0 || large > small*9/4 {
		t.Errorf("twice the line takes %d bytes of work after %d", large, small)
	}
}

// The work is what is read and what is allocated, not the time they take. Not
// parallel: the bytes allocated are those of the whole process.
//
// covers: A4
func TestLongLinesLinearWork(t *testing.T) {
	t.Run("url passwords", urlPasswordWork)
	t.Run("browser versions", browserVersionWork)
}

// urlPasswordWork reads long lines of URLs with a password: what the judge of
// each password reads adds up to no more than twice the line.
func urlPasswordWork(t *testing.T) {
	rules := builtinRules()
	r := rules[slices.IndexFunc(rules, func(r rule) bool { return r.kind == "url-credentials" })]
	at := j(":", "//u:", "pw", "@")
	for name, c := range map[string]struct {
		unit string
		hits int // in each unit
	}{
		"reserved hosts":   {"https" + at + "h.example.com ", 0},
		"other hosts":      {"https" + at + j("h.zqcorp.", "zz "), 1},
		"side by side":     {at + "h.example.com", 0},
		"joined literals":  {`"https` + at + `"+"h.example.com" `, 0},
		"joined and other": {`"https` + at + `" + "h.zqcorp` + j(".", `zz" `), 1},
		"open bracket":     {"https" + at + "[h ", 1},
		"joined bracket":   {`"https` + at + `"+"[h" `, 1},
	} {
		line := strings.Repeat(c.unit, 1000)
		kept, read := 0, 0
		for _, m := range r.submatches(line, line) {
			keep, n := judgeURLCredentials(line, m[2], m[3])
			read += n
			if keep {
				kept++
			}
		}
		if kept != 1000*c.hits {
			t.Errorf("%s: %d of %d passwords are kept, want %d", name, kept, 1000, 1000*c.hits)
		}
		if read > 2*len(line) {
			t.Errorf("%s: %d bytes read of a line of %d", name, read, len(line))
		}
	}
}

// browserVersionWork masks long lines of browser versions.
func browserVersionWork(t *testing.T) {
	work := func(times int) uint64 {
		line := strings.Repeat("Chrome/1.2.3.4 a Edg/1.2.3.4;", times)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got := lookalike.MaskBrowserVersions(line)
		runtime.ReadMemStats(&after)
		if want := strings.Repeat("Chrome/xxxxxxx a Edg/xxxxxxx;", times); got != want {
			t.Fatalf("%d times: the versions are not all masked", times)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := work(500), work(1000)
	if large > small*3 {
		t.Errorf("twice the line allocates %d bytes after %d", large, small)
	}
}
