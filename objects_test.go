package privguard

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
)

// object writes an object of kind with the given bytes, as no porcelain would
// make it, and returns its id.
func (r *gateRepo) object(kind, content string) string {
	r.t.Helper()
	cmd := repos.Command(r.dir, ScrubbedGitEnv(), "hash-object", "-t", kind, "-w", "--stdin", "--literally")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatalf("hash-object: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// identityLine is an author or committer line of a commit.
func identityLine(role, name, address string) string {
	return role + " " + name + " <" + address + "> 946684800 +0000"
}

// rawCommit puts on main a commit on top of HEAD with the tree of HEAD: the
// headers after those of the identities, then the message.
func (r *gateRepo) rawCommit(headers []string, message string) {
	r.t.Helper()
	lines := append([]string{"tree " + r.rev("HEAD^{tree}"), "parent " + r.rev("HEAD"),
		identityLine("author", "a", noreplyAddr), identityLine("committer", "c", noreplyAddr)}, headers...)
	id := r.object("commit", strings.Join(lines, "\n")+"\n\n"+message)
	r.git("update-ref", "refs/heads/main", id)
}

// bothChecks runs the check of the pre-push hook and of a first publication
// over what was added to a repository pushed before, and returns their findings.
func (r *gateRepo) bothChecks(terms ...string) map[string][]Finding {
	r.t.Helper()
	published, err := PublicationCheck{Terms: terms}.Check(context.Background(), r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	var pushed []Finding
	if err := r.push(PushCheck{Terms: terms}, r.line("refs/heads/main", zeroID)); err != nil {
		pushed = refusal(r.t, err).Findings
	}
	return map[string][]Finding{"scan": published, "check-push": pushed}
}

// madeUpID is an object id that no repository is asked about.
var madeUpID = strings.Repeat("ab", 20)

// commitText is a commit object: the headers after those of the identities,
// then the message.
func commitText(headers []string, message string) string {
	lines := append([]string{"tree " + madeUpID, "parent " + madeUpID,
		identityLine("author", "a", noreplyAddr), identityLine("committer", "c", noreplyAddr)}, headers...)
	return strings.Join(lines, "\n") + "\n\n" + message
}

// judgeCommit reads raw as a commit object and checks it.
func judgeCommit(t *testing.T, sc *Scanner, raw string) []Finding {
	t.Helper()
	c, err := parseCommit(madeUpID, raw)
	if err != nil {
		t.Fatal(err)
	}
	return sc.CheckCommit(c)
}

// tagText is a tag object of target: a further header if any, then the message.
func tagText(target, header, message string) string {
	lines := []string{"object " + target, "type commit", "tag v1", identityLine("tagger", "t", noreplyAddr)}
	if header != "" {
		lines = append(lines, header)
	}
	return strings.Join(lines, "\n") + "\n\n" + message
}

// judgeTag reads raw as a tag object and checks it.
func judgeTag(sc *Scanner, raw string) []Finding {
	_, tag := parseTag(raw)
	return sc.checkTag(tag)
}

// covers: A1
func TestCommitMessageControlCharacters(t *testing.T) {
	t.Parallel()
	forged := "\x1e" + strings.Repeat("\x1f", 5)
	// What follows a forged record separator is read as the fields of another
	// commit; the first of them, its id, is never judged.
	record := strings.Join([]string{"", "n", noreplyAddr, "n", noreplyAddr, "ok"}, "\x1f")
	for name, message := range map[string]string{
		"in the id of a forged record": "one\x1e" + email() + record,
		"a forged separator before":    "one" + forged + "two " + email(),
		"a forged separator after":     email() + forged + "two",
		"a NUL before":                 "one\x00 " + email(),
		"a NUL right after a token":    "key " + ghToken() + "\x00tail " + email(),
		"a unit separator around":      "one\x1f" + ghToken() + "\x1f" + email() + "\x1f",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found := judgeCommit(t, defaultScanner(), commitText(nil, message+"\n"))
			if !has(found, "email") {
				t.Errorf("the address is not reported: %v", found)
			}
			if strings.Contains(message, ghToken()) && !has(found, "github-pat") {
				t.Errorf("the token is not reported: %v", found)
			}
		})
	}
	t.Run("in a repository", func(t *testing.T) {
		t.Parallel()
		r := pushRepo(t, map[string]string{"a.txt": "one\n"})
		r.rawCommit(nil, "one"+forged+"two\x00"+email()+"\n")
		for check, found := range r.bothChecks() {
			if !has(found, "email") {
				t.Errorf("%s: the address is not reported: %v", check, found)
			}
		}
	})
}

// covers: A5
func TestUnreadableCommitNotClean(t *testing.T) {
	t.Parallel()
	identities := []string{identityLine("author", "a", noreplyAddr), identityLine("committer", "c", noreplyAddr)}
	after := func(headers ...string) string {
		return strings.Join(append([]string{"tree " + madeUpID}, headers...), "\n") + "\n\ntwo\n"
	}
	for name, raw := range map[string]string{
		"an unknown encoding":   after(append(identities, "encoding zq-unknown")...),
		"no author":             after(identities[1:]...),
		"an identity cut short": after("author a", identities[1]),
		"no tree first":         strings.Join(identities, "\n") + "\n\ntwo\n",
		// git converts by the first line of such a header.
		"a known encoding over two lines":    after(append(identities, asHeader("encoding", []string{"GBK", "x"}))...),
		"an unknown encoding over two lines": after(append(identities, asHeader("encoding", []string{"zq-unknown", "x"}))...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c, err := parseCommit(madeUpID, raw); err == nil {
				t.Errorf("read as %+v, want an error", c)
			}
		})
	}
	// The errors reach every way of checking a repository.
	for name, header := range map[string]string{
		"an unknown encoding in a repository": "encoding zq-unknown",
		"too large":                           "zq " + strings.Repeat("a ", MaxFileBytes/2),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := pushRepo(t, map[string]string{"a.txt": "one\n"})
			r.rawCommit([]string{header}, "two\n")
			refs, err := ParsePushRefs(strings.NewReader(r.line("refs/heads/main", zeroID)))
			if err != nil {
				t.Fatal(err)
			}
			_, scanErr := PublicationCheck{}.Check(context.Background(), r.dir)
			_, rangeErr := CommitsInRange(context.Background(), r.dir, "base..main")
			for check, err := range map[string]error{
				"scan":           scanErr,
				"check-push":     PushCheck{}.Check(context.Background(), r.dir, refs),
				"CommitsInRange": rangeErr,
			} {
				var found *Refusal
				if err == nil || errors.As(err, &found) {
					t.Errorf("%s: err = %v, want that the check could not be done", check, err)
				}
			}
		})
	}
}

// signatureBlock is a signature block of the given kind as git writes it, its
// data made up; data replaces the made-up lines.
func signatureBlock(kind string, data ...string) []string {
	if len(data) == 0 {
		data = []string{strings.Repeat("iQIzBAABCAAdFiEE", 4), strings.Repeat("Qm9ndXMr/ZGF0YQ0", 4), "Zm9vYmFy==", "=AbCd"}
	}
	lines := []string{"-----BEGIN " + kind + "-----"}
	if kind == "PGP SIGNATURE" {
		lines = append(lines, "")
	}
	return append(append(lines, data...), "-----END "+kind+"-----")
}

// asHeader is the header key with the value lines, as a commit holds it.
func asHeader(key string, lines []string) string {
	return key + " " + strings.Join(lines, "\n ")
}

// covers: A2
func TestCommitExtraHeadersChecked(t *testing.T) {
	t.Parallel()
	mergetag := func(message ...string) []string {
		return append([]string{"object " + strings.Repeat("ab", 20), "type commit", "tag v1",
			identityLine("tagger", "t", noreplyAddr), ""}, message...)
	}
	for name, c := range map[string]struct {
		header string
		want   string
	}{
		"an unknown header":          {"zqnote " + email(), "email"},
		"the name of a header":       {email() + " x", "email"},
		"a continuation line":        {asHeader("zqnote", []string{"one", email()}), "email"},
		"after a NUL":                {"zqnote one\x00" + email(), "email"},
		"a marker is not honoured":   {"zqnote " + ghToken() + " " + gitleaksAllow, "github-pat"},
		"a tree that is no id":       {"tree " + email(), "email"},
		"a parent after the authors": {"parent " + email(), "email"},
		"a mergetag message":         {asHeader("mergetag", mergetag("see "+email())), "email"},
		"a mergetag signature":       {asHeader("mergetag", mergetag(signatureBlock("PGP SIGNATURE", ghToken())...)), "github-pat"},
		"a line of a signature":      {asHeader("gpgsig", signatureBlock("PGP SIGNATURE", "Comment: "+email())), "email"},
		"a token as signature data":  {asHeader("gpgsig", signatureBlock("SSH SIGNATURE", j("AKIA", "ZQMXKPRT", "VWBN2345"))), "aws-access-token"},
		"after a signature":          {asHeader("gpgsig", append(signatureBlock("PGP SIGNATURE"), email())), "email"},
		"a signature without an end": {asHeader("gpgsig-sha256", []string{"-----BEGIN PGP SIGNATURE-----", "", ip()}), "ipv4"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if found := judgeCommit(t, defaultScanner(), commitText([]string{c.header}, "two\n")); !has(found, c.want) {
				t.Errorf("want %s, got %v", c.want, found)
			}
		})
	}
	t.Run("in a repository", func(t *testing.T) {
		t.Parallel()
		r := pushRepo(t, map[string]string{"a.txt": "one\n"})
		r.rawCommit([]string{asHeader("mergetag", mergetag("see "+email()))}, "two\n")
		for check, found := range r.bothChecks() {
			if !has(found, "email") {
				t.Errorf("%s: want email, got %v", check, found)
			}
		}
	})
}

// Only a timestamp of a plausible length is taken for one: digits in its place
// are judged as text.
func TestDigitsForATimestampChecked(t *testing.T) {
	t.Parallel()
	// A phone number of zeros, assembled so that no rule reads it here.
	number := j("139", "0000", "0000")
	stamped := func(raw, role string) string {
		line := identityLine(role, role[:1], noreplyAddr)
		return strings.Replace(raw, line, strings.Replace(line, "946684800", number, 1), 1)
	}
	for name, found := range map[string][]Finding{
		"author":    judgeCommit(t, defaultScanner(), stamped(commitText(nil, "two\n"), "author")),
		"committer": judgeCommit(t, defaultScanner(), stamped(commitText(nil, "two\n"), "committer")),
		"tagger": judgeTag(defaultScanner(), strings.Replace(tagText(madeUpID, "", "v1\n"),
			"946684800", number, 1)),
	} {
		if !has(found, "phone") {
			t.Errorf("%s: want phone, got %v", name, found)
		}
	}
}

// covers: A3
func TestTagTextAfterSignatureChecked(t *testing.T) {
	t.Parallel()
	block := signatureBlock("PGP SIGNATURE")
	join := func(lines ...string) string { return strings.Join(lines, "\n") + "\n" }
	for name, c := range map[string]struct{ header, message, want string }{
		"after a signature":         {message: join(append(block, email())...), want: "email"},
		"a marker without a block":  {message: join("v1", "-----BEGIN PGP SIGNATURE-----", email()), want: "email"},
		"a block without an end":    {message: join("v1", "-----BEGIN SSH SIGNATURE-----", ghToken()), want: "github-pat"},
		"a line of a block":         {message: join(signatureBlock("PGP SIGNATURE", "at "+ip())...), want: "ipv4"},
		"a block before the last":   {message: join(append(signatureBlock("PGP SIGNATURE", j("AKIA", "ZQMXKPRT", "VWBN2345")), block...)...), want: "aws-access-token"},
		"after a NUL":               {message: "v1\x00" + email() + "\n", want: "email"},
		"an unknown header":         {header: "zqnote " + email(), message: "v1\n", want: "email"},
		"a second signature header": {header: asHeader("gpgsig-sha256", append(block, email())), message: "v1\n", want: "email"},
		"a tagger line cut short":   {header: "tagger " + email(), message: "v1\n", want: "email"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if found := judgeTag(defaultScanner(), tagText(madeUpID, c.header, c.message)); !has(found, c.want) {
				t.Errorf("want %s, got %v", c.want, found)
			}
		})
	}
	t.Run("in a repository", func(t *testing.T) {
		t.Parallel()
		r := pushRepo(t, map[string]string{"a.txt": "one\n"})
		r.git("update-ref", "refs/tags/v1", r.object("tag", tagText(r.rev("HEAD"), "", join(append(block, email())...))))
		published, err := PublicationCheck{}.Check(context.Background(), r.dir)
		if err != nil {
			t.Fatal(err)
		}
		var pushed []Finding
		if err := r.push(PushCheck{}, r.line("refs/tags/v1", zeroID)); err != nil {
			pushed = refusal(t, err).Findings
		}
		for check, found := range map[string][]Finding{"scan": published, "check-push": pushed} {
			if !has(found, "email") {
				t.Errorf("%s: want email, got %v", check, found)
			}
		}
	})
}

// covers: A4
func TestNoreplyLocalPartChecked(t *testing.T) {
	t.Parallel()
	const github, other = "@users.noreply.github.com", "@users.noreply.example"
	word := "zq" + "alias"
	sc, err := New(Config{Literals: []string{word, "4815162342"}, Vault: wordFinder("990" + "000321")})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ address, want string }{
		"a token":                         {ghToken() + other, "name-github-pat"},
		"a token in the GitHub form":      {"12345+" + ghToken() + github, "name-github-pat"},
		"a token that looks like a name":  {j("AKIA", "ZQMXKPRT", "VWBN2345") + github, "name-aws-access-token"},
		"a word":                          {word + other, "name-owner-literal"},
		"a word as part of an address":    {"bot+" + word + github, "name-owner-literal"},
		"a word for the number of GitHub": {"4815162342+zqbot" + github, "name-owner-literal"},
		"a real value":                    {"990" + "000321" + other, "name-real-data"},
		"a real value in the GitHub form": {"990" + "000321+zqbot" + github, "name-real-data"},
		"a token in the domain":           {"noreply@" + ghToken() + ".zz", "name-github-pat"},
		"the account of GitHub":           {word + github, ""},
		"the account behind its number":   {"12345+" + word + github, ""},
		"an app of GitHub":                {"12345+" + word + "[bot]" + github, ""},
		"a plain address":                 {"noreply@example.com", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clean := Commit{ID: "c1", AuthorName: "a", AuthorEmail: noreplyAddr, CommitterName: "c", CommitterEmail: noreplyAddr}
			author, committer := clean, clean
			author.AuthorEmail, committer.CommitterEmail = c.address, c.address
			for who, found := range map[string][]Finding{
				"author":    sc.CheckCommit(author),
				"committer": sc.CheckCommit(committer),
				"tagger":    sc.checkTag(tagObject{name: "v1", tagger: "t", email: c.address}),
			} {
				if got := strings.Join(kinds(found), ","); got != c.want {
					t.Errorf("%s: findings %q, want %q", who, got, c.want)
				}
			}
		})
	}
}

// armoured is made-up base64 of size bytes in lines of width, the same for the
// same seed, as the data of a signature is.
func armoured(seed string, size, width int) []string {
	var data []byte
	for sum := sha256.Sum256([]byte(seed)); len(data) < size; sum = sha256.Sum256(sum[:]) {
		data = append(data, sum[:]...)
	}
	encoded := base64.StdEncoding.EncodeToString(data[:size])
	var lines []string
	for ; len(encoded) > width; encoded = encoded[width:] {
		lines = append(lines, encoded[:width])
	}
	return append(lines, encoded)
}

func TestSignedObjectsStayClean(t *testing.T) {
	t.Parallel()
	sc, err := New(Config{Literals: []string{"zq" + "alias"}})
	if err != nil {
		t.Fatal(err)
	}
	pgp := func(seed string) []string {
		return signatureBlock("PGP SIGNATURE", append(armoured(seed, 566, 64), "="+armoured("sum"+seed, 3, 4)[0])...)
	}
	ssh := func(seed string) []string { return signatureBlock("SSH SIGNATURE", armoured(seed, 300, 70)...) }
	x509 := signatureBlock("SIGNED MESSAGE", armoured("x509", 2000, 64)...)
	merged := func(target string) string {
		lines := append([]string{"object " + target, "type commit", "tag v0",
			identityLine("tagger", "t", noreplyAddr), "", "Release v0"}, pgp("merged")...)
		return asHeader("mergetag", lines)
	}
	signedTag := func(target string, signature []string) string {
		return tagText(target, "", "Release v1\n\n"+strings.Join(signature, "\n")+"\n")
	}
	for i := range 20 {
		seed := strconv.Itoa(i)
		for kind, signature := range map[string][]string{"PGP": pgp("commit" + seed), "SSH": ssh("commit" + seed)} {
			if found := judgeCommit(t, sc, commitText([]string{asHeader("gpgsig", signature)}, "signed\n")); len(found) > 0 {
				t.Errorf("commit %s signed with %s: %v", seed, kind, found)
			}
			if found := judgeTag(sc, signedTag(madeUpID, signature)); len(found) > 0 {
				t.Errorf("tag %s signed with %s: %v", seed, kind, found)
			}
		}
	}
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.rawCommit([]string{asHeader("gpgsig", pgp("commit"))}, "signed with PGP\n")
	r.rawCommit([]string{asHeader("gpgsig", ssh("commit"))}, "signed with SSH\n")
	r.rawCommit([]string{merged(r.rev("HEAD")), asHeader("gpgsig-sha256", x509), "encoding ISO-8859-1"}, "merge v0\n")
	r.git("update-ref", "refs/tags/v1", r.object("tag", signedTag(r.rev("HEAD"), pgp("tag"))))
	published, err := PublicationCheck{Terms: []string{"zq" + "alias"}}.Check(context.Background(), r.dir)
	if err != nil || len(published) > 0 {
		t.Errorf("scan: %v %v", published, err)
	}
	if err := r.push(PushCheck{}, r.line("refs/heads/main", zeroID)+r.line("refs/tags/v1", zeroID)); err != nil {
		t.Errorf("check-push: %v", err)
	}
}

// A message in another encoding is judged converted and as written.
func TestCommitInAnotherEncoding(t *testing.T) {
	t.Parallel()
	// Two Chinese characters in UTF-8 and in GBK.
	const word, gbk = "\u6d4b\u8bd5", "\xb2\xe2\xca\xd4"
	sc, err := New(Config{Literals: []string{word}})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ encoding, message, want string }{
		"converted":  {"GBK", "see " + gbk + "\n", "owner-literal"},
		"as written": {"UTF-16LE", "see " + email() + "\n", "email"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if found := judgeCommit(t, sc, commitText([]string{"encoding " + c.encoding}, c.message)); !has(found, c.want) {
				t.Errorf("want %s, got %v", c.want, found)
			}
		})
	}
}
