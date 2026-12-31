package privguard

import (
	"strings"
	"testing"
)

// masked is what a Scanner whose words list is word makes of line: Redact's
// text, after checking that the scan agrees on whether there is a hit.
func masked(t *testing.T, word, line string) string {
	t.Helper()
	sc, err := New(Config{Literals: []string{word}})
	if err != nil {
		t.Fatal(err)
	}
	out := sc.Redact(line)
	if found := len(sc.ScanText("t", line)) > 0; found != (out != line) {
		t.Errorf("%q in %q: scan finds %v, Redact gives %q", word, line, found, out)
	}
	return out
}

func TestTermInsideIdentifier(t *testing.T) {
	// covers: A1
	t.Parallel()
	const word, lit = "zorblat", "[redacted:owner-literal]"
	up := strings.ToUpper(word)
	title := up[:1] + word[1:]
	for name, c := range map[string]struct{ word, line, want string }{
		"snake, before":   {word, word + "_id := 1", lit + "_id := 1"},
		"snake, after":    {word, "db_" + word, "db_" + lit},
		"constant":        {word, "MAX_" + up + "_SIZE", "MAX_" + lit + "_SIZE"},
		"camel, before":   {word, word + "Client", lit + "Client"},
		"camel, after":    {word, "new" + title, "new" + lit},
		"Pascal, inside":  {word, "Get" + title + "Name", "Get" + lit + "Name"},
		"acronym before":  {word, "HTTP" + title, "HTTP" + lit},
		"acronym itself":  {word, up + "Server", lit + "Server"},
		"digit after":     {word, word + "2", lit + "2"},
		"digit before":    {word, "v2" + word, "v2" + lit},
		"letters, digits": {"ab12", "x_ab12_y", "x_" + lit + "_y"},
		"ends in a digit": {"zorb7", "zorb7_key zorb7Key", lit + "_key zorb7Key"},
		"twice":           {word, word + "_" + word, lit + "_" + lit},
		"after a reject":  {"abab", "xab" + "ab_abab", "xabab_" + lit},
		"overlapping":     {"ab_ab", "xab_ab_ab", "xab_" + lit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := masked(t, c.word, c.line); got != c.want {
				t.Errorf("%q in %q: got %q, want %q", c.word, c.line, got, c.want)
			}
		})
	}
}

func TestTermInsideIdentifierLimits(t *testing.T) {
	t.Parallel()
	const word = "zorblat"
	up := strings.ToUpper(word)
	title := up[:1] + word[1:]
	for name, c := range map[string]struct{ word, line string }{
		"3 letters, snake":      {"zqv", "zqv_id db_zqv"},
		"3 letters, camel":      {"zqv", "newZqv zqvClient HTTPZqv"},
		"2 letters and digits":  {"q7", "x_q7_y q7Name"},
		"3 letters, digits":     {"zqv", "zqv2 v2zqv"},
		"inside lower case":     {word, "x" + word + " " + word + "x"},
		"plural":                {word, word + "s " + title + "s " + up + "s"},
		"all capitals, joined":  {word, up + "ID ID" + up},
		"capital, no hump":      {word, "X" + word + " x" + up[:1] + word[1:] + "x"},
		"digit beside a digit":  {"zorb7", "zorb72"},
		"digit before a digit":  {"7zorb", "27zorb"},
		"Chinese word, letters": {"星桥计划", "x星桥计划 星桥计划ID"},
		"number, digits":        {"4821", "14821 48210 x4821 4821x"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := masked(t, c.word, c.line); got != c.line {
				t.Errorf("%q in %q: got %q, want it unchanged", c.word, c.line, got)
			}
		})
	}
}

func TestChineseAndNumberTermBesideUnderscore(t *testing.T) {
	// covers: A3
	t.Parallel()
	const word, number, lit = "星桥计划", "4821", "[redacted:owner-literal]"
	for name, c := range map[string]struct{ word, line, want string }{
		"Chinese, underscores": {word, "db_" + word + "_v", "db_" + lit + "_v"},
		"Chinese, digits":      {word, "2" + word + "3", "2" + lit + "3"},
		"Chinese, two letters": {"星桥", "星桥_1", lit + "_1"},
		"number, underscores":  {number, "id_" + number + "_x", "id_" + lit + "_x"},
		"short number":         {"482", "a_482", "a_" + lit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := masked(t, c.word, c.line); got != c.want {
				t.Errorf("%q in %q: got %q, want %q", c.word, c.line, got, c.want)
			}
		})
	}
}
