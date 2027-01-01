package privguard

import (
	"strings"
	"testing"
)

const vaultKind = "vault-service-token"

// A method of a value called s can look like a Vault token of the old form:
// 24 characters behind the dot, with the digits of a type size in them.
//
// covers: A1
func TestVaultTokenNotMethodName(t *testing.T) {
	t.Parallel()
	names := []string{
		j("ReadUint16", "LengthPrefixed"),
		j("ReadUint24", "LengthPrefixed"),
		j("DecodeBase64", "StringIntoBytes"),
	}
	afters := []string{")", "))", ",", ":", ".", ". Next", "}", "]", "(&x)"}
	sc := mustScanner(t, Config{})
	for _, name := range names {
		for _, after := range afters {
			line := "ok := check(" + j("s", ".") + name + after
			if got := sc.Scan("a.go", []byte(line+"\n")); has(got, vaultKind) {
				t.Errorf("%s before %q refused", name, after)
			}
			if got := Redact(line); strings.Contains(got, "redacted") {
				t.Errorf("%s before %q: redacted to %q", name, after, got)
			}
		}
	}
}

// A token with two numbers or more is one before the same punctuation, and a
// token with one number is one wherever it was one before.
func TestVaultTokenStillReported(t *testing.T) {
	t.Parallel()
	twoNumbers := j("s", ".", "Qm7Rk2Vx", "TbLpHnWd", "FzGcJyNa")
	oneNumber := j("s", ".", "QmRkVxTb", "LpHn48Wd", "FzGcJyNa")
	var lines []string
	for _, after := range []string{")", ",", ":", ".", ". Next", "}", "]", "&", "|", "#", `\t`} {
		lines = append(lines, "see ("+twoNumbers+after)
	}
	for _, around := range [][2]string{{`"`, `"`}, {"'", "'"}, {"`", "`"}, {"", ""}, {"", " x"}, {"", ";"}, {"", `\n`}} {
		lines = append(lines, "v = "+around[0]+oneNumber+around[1], "v = "+around[0]+twoNumbers+around[1])
	}
	sc := mustScanner(t, Config{})
	for i, line := range lines {
		if got := sc.Scan("a.go", []byte(line+"\n")); !has(got, vaultKind) {
			t.Errorf("line %d passes: %q", i, strings.NewReplacer(oneNumber, "<one>", twoNumbers, "<two>").Replace(line))
		}
	}
}
