package review

import (
	"strings"
	"testing"
)

// keyLine is the first or last line of an invented private key.
func keyLine(word, kind string) string { return j("-----", word, " ", kind, "PRIV", "ATE KEY") }

// covers: A4
func TestPrivateKeyBlockIsWithheld(t *testing.T) {
	t.Parallel()
	begin, end := keyLine("BEGIN", "RSA ")+"-----", keyLine("END", "RSA ")+"-----"
	pgpBegin, pgpEnd := keyLine("BEGIN", "PGP ")+" BLOCK-----", keyLine("END", "PGP ")+" BLOCK-----"
	const hidden = "[withheld]"
	for name, c := range map[string]struct{ text, want []string }{
		"key":                 {[]string{"a", begin, "Zm9v", "", "YmFy", end, "b"}, []string{"a", hidden, hidden, hidden, hidden, hidden, "b"}},
		"key in code":         {[]string{"k := `" + begin, "Zm9v", end + "`", "b"}, []string{hidden, hidden, hidden, "b"}},
		"two keys":            {[]string{begin, "Zm9v", end, "a", begin, "YmFy", end}, []string{hidden, hidden, hidden, "a", hidden, hidden, hidden}},
		"next key on the end": {[]string{begin, "Zm9v", end + begin, "YmFy", end, "b"}, []string{hidden, hidden, hidden, hidden, hidden, "b"}},
		"PGP key":             {[]string{pgpBegin, "Zm9v", pgpEnd, "b"}, []string{hidden, hidden, hidden, "b"}},
		"another end":         {[]string{begin, "Zm9v", "-----END CERTIFICATE-----", "YmFy", end, "b"}, []string{hidden, hidden, hidden, hidden, hidden, "b"}},
		"no end":              {[]string{"a", begin, "Zm9v", "b"}, []string{"a", hidden, hidden, hidden}},
		"on one line":         {[]string{begin + "x" + end, "b"}, []string{begin + "x" + end, "b"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRepo(t)
			r.commit(strings.Join(c.text, "\n"), "a.txt", strings.Join(c.text, "\n")+"\n")
			var got []string
			for _, l := range r.collect(Request{}).Blocks[0].Lines {
				got = append(got, l.Text)
			}
			same(t, "file", got, c.want)

			seen := r.commit("seen")
			r.commit(strings.Join(c.text, "\n"))
			got = nil
			for _, l := range r.collect(Request{From: Position{Done: seen}}).Blocks[0].Lines {
				got = append(got, l.Text)
			}
			same(t, "message", got, c.want)
		})
	}
	t.Run("only a part is new", func(t *testing.T) {
		r := newRepo(t)
		seen := r.commit("seen", "a.txt", strings.Join([]string{"a", begin, "Zm9v", "YmFy", end, "b"}, "\n"))
		r.commit("more", "a.txt", strings.Join([]string{"a", begin, "Zm9v", "bmV3", "YmFy", end, "b", "c"}, "\n"))
		got := lines(r.collect(Request{From: Position{Done: seen}}))
		// b had no newline at its end; it is a new line of the file.
		same(t, "lines", got, []string{"message:1:more", "a.txt:4:[withheld]", "a.txt:7:b", "a.txt:8:c"})
	})
}
