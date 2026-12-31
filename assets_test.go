package privguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// assetBytes is the content of a binary asset that holds each of values among
// bytes that are no text. A value touches them: nothing else delimits it.
func assetBytes(values ...string) string {
	return "\x89PNG\r\n\x1a\n\x00\x00\x00\x0d" + strings.Join(values, "\x00\xf3\n\x01\xfe") + "\xff\x00"
}

// judgedBy is what every check of content says about files that one commit
// adds: for each entry point its findings as "file kind", each once.
type judgedBy struct {
	terms    []string
	approved []ApprovedImage
	known    ValueFinder // PushGate takes none: it is not asked then
}

func (by judgedBy) verdicts(t *testing.T, files map[string]string) map[string][]string {
	t.Helper()
	ctx := context.Background()
	r := newGateRepo(t, map[string]string{"a.txt": "keep\n"})
	r.commit("work", noreplyAddr, files)
	out := map[string][]string{}
	add := func(entry string, found []Finding) {
		for _, f := range found {
			file, _, _ := strings.Cut(f.File, "@")
			out[entry] = append(out[entry], file+" "+f.Kind)
		}
		slices.Sort(out[entry])
		out[entry] = slices.Compact(out[entry])
	}
	refused := func(err error) []Finding {
		var ref *Refusal
		if err != nil && !errors.As(err, &ref) {
			t.Fatal(err)
		}
		if ref == nil {
			return nil
		}
		return ref.Findings
	}

	sc := mustScanner(t, Config{Literals: by.terms, Approved: by.approved, Vault: by.known})
	var scanned []Finding
	for name, body := range files {
		scanned = append(scanned, sc.Scan(name, []byte(body))...)
	}
	add("Scan", scanned)

	if by.known == nil {
		terms := filepath.Join(t.TempDir(), "terms.txt")
		if err := os.WriteFile(terms, []byte(strings.Join(by.terms, "\n")), 0o600); err != nil {
			t.Fatal(err)
		}
		gate := PushGate{TermsPath: terms, Approved: approving(by.approved...)}
		add("PushGate", refused(gate.Check(ctx, r.dir, "base", "HEAD")))
	}

	head, _, err := CommitID(ctx, r.dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	push := PushCheck{Terms: by.terms, Approved: by.approved, Vault: by.known}
	refs := []PushRef{{"refs/heads/main", head, "refs/heads/main", strings.Repeat("0", len(head))}}
	add("PushCheck", refused(push.Check(ctx, r.dir, refs)))

	found, err := PublicationCheck{Terms: by.terms, Approved: by.approved, Vault: by.known}.Check(ctx, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	var tree, history []Finding
	for _, f := range found {
		if strings.Contains(f.File, "@") {
			history = append(history, f)
		} else {
			tree = append(tree, f)
		}
	}
	add("scan tree", tree)
	add("scan history", history)

	at, err := PinRefs(ctx, r.dir)
	if err != nil {
		t.Fatal(err)
	}
	judged, err := PublicationCheck{Terms: by.terms, Approved: by.approved, Vault: by.known}.Judge(ctx, r.dir, at, Leniency{})
	if err != nil {
		t.Fatal(err)
	}
	var matches []Finding
	for _, j := range judged {
		matches = append(matches, j.Finding)
	}
	add("compare", matches)
	return out
}

// expect fails unless every entry point finds exactly want in files.
func (by judgedBy) expect(t *testing.T, files map[string]string, want ...string) {
	t.Helper()
	got := by.verdicts(t, files)
	slices.Sort(want)
	for _, entry := range []string{"Scan", "PushGate", "PushCheck", "scan tree", "scan history", "compare"} {
		if entry == "PushGate" && by.known != nil {
			continue
		}
		if !slices.Equal(got[entry], want) {
			t.Errorf("%s: %q, want %q", entry, got[entry], want)
		}
	}
}

// covers: A1
func TestAssetSecretReported(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"a.png": assetBytes(ghToken()),
		"b.wav": assetBytes(pem()),
		"c.ttf": assetBytes(j("https://bot:", "s3cr3tvalue@host", ".zqcorp.zz/x")),
		"d.ico": assetBytes(j("passw", `ord = "Zq8vN2mK5x"`)),
		// No marker is honoured in an asset.
		"e.mp3": assetBytes(ghToken() + " gitleaks" + ":allow"),
		// The rule of this token wants a quote, a space, ";" or the end of
		// the line after it: no byte of an asset may stand in the way.
		"f.png": assetBytes(npmToken()),
		"g.png": "\x00" + npmToken() + "\x9a\x00",
		"h.png": "\x00" + npmToken() + "\x01",
		"i.png": "\x00" + npmToken() + "é\x00",
	}
	judgedBy{}.expect(t, files,
		"a.png github-pat", "b.wav private-key", "c.ttf url-credentials", "d.ico password-literal", "e.mp3 github-pat",
		"f.png npm-access-token", "g.png npm-access-token", "h.png npm-access-token", "i.png npm-access-token")
}

func npmToken() string { return j("np", "m_", "r7kq2mx9vl4tp8wz3bn6", "cd1fg5hj0sa2yu9a") }

// covers: A5
func TestApprovedImageSecretReported(t *testing.T) {
	t.Parallel()
	body := assetBytes(ghToken()) + strings.Repeat("\x00", MaxImageBytes)
	by := judgedBy{approved: []ApprovedImage{{diagram, digest(body)}}}
	by.expect(t, map[string]string{diagram: body}, diagram+" github-pat")
}

// covers: A2
func TestAssetTermReported(t *testing.T) {
	t.Parallel()
	t.Run("words", func(t *testing.T) {
		t.Parallel()
		// Just long enough: four letters, two Chinese characters, six digits.
		by := judgedBy{terms: []string{"zqvx", "星河", "739150"}}
		files := map[string]string{
			"a.png": assetBytes("ZQVX"),
			"b.ogg": assetBytes("星河"),
			"c.otf": assetBytes("739,150"),
		}
		by.expect(t, files,
			"a.png owner-literal", "b.ogg owner-literal", "c.otf owner-literal")
	})
	t.Run("vault", func(t *testing.T) {
		t.Parallel()
		by := judgedBy{known: mustLoad(t, vaultDir(t, []string{"8642135.7"}, "example"))}
		by.expect(t, map[string]string{"a.flac": assetBytes("8,642,135.70")}, "a.flac real-data")
	})
}

// covers: A3
func TestAssetNoiseNotReported(t *testing.T) {
	t.Parallel()
	// Too short for the raw bytes of an asset, but words all the same in text:
	// two and three letters, four and five digits (also written with a
	// separator), one Chinese character.
	short := []string{"qz", "zqv", "7391", "58,213", "龘"}
	noise := []string{
		email(), ip(), ip() + ":8080", homePath(), winPath(), phoneNoise(), cardNoise(),
		j("db.zqcorp.", "zz:5432"), j("-100", "1234567890"),
		j("api_", "key = ", "Zq8vN2mK5xR9tB3wL7"), // only advised about in text
	}
	by := judgedBy{terms: append([]string{"zqvx"}, short...)}
	by.expect(t, map[string]string{
		"a.png":  assetBytes(append(noise, short...)...),
		"b.jpg":  assetBytes(append(short, "zqvx")...),
		"c.txt":  "zqv\n",
		"d.html": "58213\n",
	}, "b.jpg owner-literal", "c.txt owner-literal", "d.html owner-literal")
}

// Numbers that the phone and card rules refuse in text.
func phoneNoise() string { return j("139", "0000", "0000") }

func cardNoise() string { return j("400000", "000000", "0002") }

// covers: A4
func TestAssetNamedWindowsProgram(t *testing.T) {
	t.Parallel()
	const program = "MZ\x90\x00\x03\x00\x00\x00"
	// The header of a program is enough, with a NUL byte or without; what a
	// refused program holds is not searched.
	got := judgedBy{}.verdicts(t, map[string]string{
		"a.png": program + " " + ghToken(),
		"b.wav": program,
		"c.ttf": "MZ text without a zero byte\n",
		"d.svg": "MZ text without a zero byte\n",
	})
	want := []string{"a.png binary", "b.wav binary", "c.ttf binary", "d.svg binary"}
	// The file rules are not those of the tree: a scan has them from the history.
	for entry, found := range map[string][]string{"Scan": want, "PushGate": want, "PushCheck": want,
		"scan history": want, "compare": want, "scan tree": nil} {
		if !slices.Equal(got[entry], found) {
			t.Errorf("%s: %q, want %q", entry, got[entry], found)
		}
	}
}
