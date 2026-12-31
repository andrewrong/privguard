package privguard

import (
	"strings"
	"testing"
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
