package privguard

import (
	"strings"
	"testing"
)

// zeros is a phone number of zeros. Its digits are base64 too, and too few to be
// searched for as bytes: only the reading as text finds it.
func zeros() string { return j("139", "0000", "0000") }

func TestMalformedSignatureAndDuplicateHeaders(t *testing.T) {
	t.Parallel()
	const begin = "-----BEGIN PGP SIGNATURE-----"
	noEnd := []string{begin, "", zeros()}
	otherEnd := []string{begin, "", zeros(), "-----END SSH SIGNATURE-----"}
	forged := signatureBlock("PGP SIGNATURE", zeros())
	for name, c := range map[string]struct{ header, want string }{
		"a block without an end":        {asHeader("gpgsig", noEnd), "phone"},
		"an END of another label":       {asHeader("gpgsig", otherEnd), "phone"},
		"a block in an unknown header":  {asHeader("zqnote", forged), "phone"},
		"a second author":               {identityLine("author", "a", email()), "email"},
		"a second committer":            {identityLine("committer", "c", email()), "email"},
		"a token before a control byte": {"zqnote " + npmToken() + "\x01", "npm-access-token"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if found := judgeCommit(t, defaultScanner(), commitText([]string{c.header}, "two\n")); !has(found, c.want) {
				t.Errorf("want %s, got %v", c.want, found)
			}
		})
	}
	for name, message := range map[string][]string{
		"a tag block without an end":      noEnd,
		"a tag END of another label":      otherEnd,
		"a token before a control byte":   {npmToken() + "\x01"},
		"a token before a NUL in message": {npmToken() + "\x00"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := "phone"
			if strings.Contains(message[0], npmToken()) {
				want = "npm-access-token"
			}
			raw := tagText(madeUpID, "", strings.Join(message, "\n")+"\n")
			if found := judgeTag(defaultScanner(), raw); !has(found, want) {
				t.Errorf("want %s, got %v", want, found)
			}
		})
	}
	// A signature as git writes it is no finding in a mergetag: its lines of
	// base64 are read as bytes, where the short word is not looked for.
	t.Run("a real signature in a mergetag", func(t *testing.T) {
		t.Parallel()
		sc := mustScanner(t, Config{Literals: []string{"Zq7"}})
		data := append(armoured("merged", 566, 64), strings.Repeat("A", 30)+"/Zq7/"+strings.Repeat("A", 29), "=AbCd")
		lines := append([]string{"object " + madeUpID, "type commit", "tag v1",
			identityLine("tagger", "t", noreplyAddr), "", "v1"}, signatureBlock("PGP SIGNATURE", data...)...)
		if found := judgeCommit(t, sc, commitText([]string{asHeader("mergetag", lines)}, "merge v1\n")); len(found) > 0 {
			t.Errorf("found %v", found)
		}
	})
}

func TestUndecodableAndMarkedIdentityNotClean(t *testing.T) {
	t.Parallel()
	// Encodings of which a reader gets replacement characters only.
	for _, name := range []string{"replacement", "ISO-2022-KR", "hz-gb-2312"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c, err := parseCommit(madeUpID, commitText([]string{"encoding " + name}, "two\n")); err == nil {
				t.Errorf("read as %+v, want an error", c)
			}
		})
	}
	t.Run("a tag that cannot be parsed", func(t *testing.T) {
		t.Parallel()
		if found := judgeTag(defaultScanner(), " x\nsee "+email()+"\n"); !has(found, "email") {
			t.Errorf("want email, got %v", found)
		}
	})
	t.Run("a marker in a noreply address", func(t *testing.T) {
		t.Parallel()
		address := ghToken() + " " + gitleaksAllow + "@users.noreply.example"
		for who, found := range map[string][]Finding{
			"author":   judgeCommit(t, defaultScanner(), strings.Replace(commitText(nil, "two\n"), noreplyAddr, address, 1)),
			"tagger":   judgeTag(defaultScanner(), strings.Replace(tagText(madeUpID, "", "v1\n"), noreplyAddr, address, 1)),
			"mergetag": judgeCommit(t, defaultScanner(), commitText([]string{mergeOf(address)}, "merge v1\n")),
		} {
			if !has(found, "name-github-pat") {
				t.Errorf("%s: want name-github-pat, got %v", who, found)
			}
		}
	})
}

func TestAssetEverySuffixSearched(t *testing.T) {
	t.Parallel()
	own := "zqown-" + strings.Repeat("0", 8) // a made-up value of the caller
	sc := mustScanner(t, Config{OwnSecrets: []string{own}})
	suffixes := []string{"png", "jpg", "jpeg", "gif", "webp", "ico", "mp3", "wav", "ogg", "m4a", "flac", "woff", "woff2", "ttf", "otf"}
	for _, suffix := range suffixes {
		for _, name := range []string{"a." + suffix, "a." + strings.ToUpper(suffix)} {
			if found := sc.Scan(name, []byte(assetBytes(ghToken()))); !has(found, "github-pat") {
				t.Errorf("%s: want github-pat, got %v", name, found)
			}
		}
	}
	// The first NUL far into the file: past 512, within the 8000 that decide.
	late := []byte(ghToken() + "\x9a" + strings.Repeat("a", 3000) + "\x00")
	if found := sc.Scan("late.png", late); !has(found, "github-pat") {
		t.Errorf("a NUL after 3000 bytes: want github-pat, got %v", found)
	}
	if found := sc.Scan("own.png", []byte(assetBytes(own))); !has(found, "own-secret") {
		t.Errorf("a secret of the project: want own-secret, got %v", found)
	}
	// Over the limit the file is refused as it is, and not searched.
	big := []byte(assetBytes(ghToken()) + strings.Repeat("\x00", MaxFileBytes))
	if found := sc.Scan("big.png", big); len(found) == 0 || has(found, "github-pat") {
		t.Errorf("over the limit: got %v", found)
	}
}
