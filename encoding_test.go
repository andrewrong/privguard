package privguard

import "testing"

// covers: A3
func TestCommitEncodingAliases(t *testing.T) {
	t.Parallel()
	// Each word as the encoding writes it.
	for name, c := range map[string]struct{ word, written string }{
		"CP936": {"\u6d4b\u8bd5", "\xb2\xe2\xca\xd4"},
		"cp936": {"\u6d4b\u8bd5", "\xb2\xe2\xca\xd4"},
		"CP950": {"\u6e2c\u8a66", "\xb4\xfa\xb8\xd5"},
		"CP932": {"\u8a66\u9a13", "\x8e\x8e\x8c\xb1"},
		"CP949": {"\uc2dc\ud5d8", "\xbd\xc3\xc7\xe8"},
		"eucJP": {"\u8a66\u9a13", "\xbb\xee\xb8\xb3"},
		"CP850": {"zq\u00e9t\u00e9", "zq\x82t\x82"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sc := mustScanner(t, Config{Literals: []string{c.word}})
			raw := commitText([]string{"encoding " + name}, "see "+c.written+"\n")
			if found := judgeCommit(t, sc, raw); !has(found, "owner-literal") {
				t.Errorf("want the word, got %v", found)
			}
		})
	}
}
