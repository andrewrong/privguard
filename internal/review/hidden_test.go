package review

import (
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

// handWritten commits fake data with a manifest written by hand, one that says
// hidden for keep_hidden, and returns the heading of the data file.
func handWritten(t *testing.T, hidden int) string {
	t.Helper()
	data, err := fake.JSON([]byte(`{"who":"Zorptown"}`), fake.Options{Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"version":1,"generator":"privguard fake","keep":[],"keep_hidden":%d,"sha256":"%x"}`,
		hidden, sha256.Sum256(data))
	r := newRepo(t)
	seen := r.commit("seen", "a.txt", "one\n")
	r.commit("work", "a.fake.json", string(data), "a.fake.meta.json", meta+"\n")
	for _, prompt := range r.prompts(seen, 0, 100_000) {
		for line := range strings.Lines(prompt) {
			if strings.HasPrefix(line, "#") && strings.Contains(line, "file a.fake.json ") {
				return line
			}
		}
	}
	t.Fatal("no prompt has a heading of the data file")
	return ""
}

// covers: A1
func TestForgedKeepHiddenNeverReachesHeading(t *testing.T) {
	t.Parallel()
	for _, hidden := range []int{-1, -424242, 1000, 81234567} {
		t.Run(strconv.Itoa(hidden), func(t *testing.T) {
			t.Parallel()
			heading := handWritten(t, hidden)
			if strings.Contains(heading, markStart) || strings.Contains(heading, strconv.Itoa(hidden)) {
				t.Errorf("heading: %s", heading)
			}
		})
	}
}

func TestKeepHiddenInRangeIsMarked(t *testing.T) {
	t.Parallel()
	for hidden, want := range map[int]string{
		0: "; no kept fields]", 1: "; not named: 1]", 999: "; not named: 999]",
	} {
		t.Run(strconv.Itoa(hidden), func(t *testing.T) {
			t.Parallel()
			if heading := handWritten(t, hidden); !strings.Contains(heading, markStart+want) {
				t.Errorf("heading: %s", heading)
			}
		})
	}
}
