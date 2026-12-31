package privguard

import (
	"slices"
	"strings"
	"testing"
)

// foreignPhone is a made-up number of the range set aside for fiction, with a
// country code, its parts joined by sep.
func foreignPhone(sep string) string {
	return j("+", strings.Join([]string{"1", "202", "555", "0100"}, sep))
}

// besideCard passes the check digit of a card scheme and is nobody's card.
func besideCard(sep string) string {
	return strings.Join([]string{"4000", "0000", "0000", "0002"}, sep)
}

// bothMasked wants the two values of line reported as kinds and both masked.
func bothMasked(t *testing.T, cfg Config, line, first, second string, want []string) {
	t.Helper()
	got := scanKinds(t, cfg, line)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	sc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out := sc.Redact(line); strings.Contains(out, first) || strings.Contains(out, second) {
		t.Errorf("a value is left: %d marker(s)", strings.Count(out, "[redacted:"))
	}
}

// covers: A1
func TestInternationalPhoneBesideValue(t *testing.T) {
	t.Parallel()
	for phoneName, phone := range map[string]string{
		"spaced": foreignPhone(" "), "hyphenated": foreignPhone("-"),
		"code apart": j("+1 ", "2025550100"), "together": foreignPhone(""),
	} {
		for name, next := range map[string]struct{ value, kind string }{
			"address":        {ip(), "ipv4"},
			"mobile":         {mobile(), "phone"},
			"card":           {besideCard(""), "card-number"},
			"card in groups": {besideCard(" "), "card-number"},
			"card, hyphens":  {besideCard("-"), "card-number"},
		} {
			for _, sep := range []string{" ", "-"} {
				t.Run(phoneName+sep+name, func(t *testing.T) {
					t.Parallel()
					bothMasked(t, Config{}, phone+sep+next.value, phone, next.value, []string{"phone", next.kind})
				})
			}
		}
	}
}

// Existing behaviour: ordinary numbers behind a number make no phone finding.
func TestAdjacentPhoneNoFalseAlarm(t *testing.T) {
	t.Parallel()
	phone := foreignPhone(" ")
	for name, line := range map[string]string{
		"decimal":             phone + " 1.25",
		"version":             phone + " 10.20.30",
		"five dotted parts":   phone + " 10.20.30.40.50",
		"no address":          phone + " 999.999.999.999",
		"long digits":         phone + " " + strings.Repeat("7", 20),
		"long digits, hyphen": phone + "-" + strings.Repeat("7", 20),
		"wrong check digit":   phone + " " + j("4000", "0000", "0000", "0001"),
		"sum and address":     "x+1 2 3 " + ip(),
		"version string":      j("v1.2.3+4", " 5.6.7"),
		"long decimal":        j("+1.", "139", "0000", "0001", "23"),
	} {
		if n := phoneHits(t, line); n != 0 {
			t.Errorf("%s: %d phone hit(s), want 0", name, n)
		}
	}
}

// covers: A2
func TestAzureSecretBoundaries(t *testing.T) {
	t.Parallel()
	const kind = "azure-ad-client-secret"
	first, second := azureSecret("e2"), azureSecret("u9")
	for _, after := range []string{":", ";", "=", "/", "|", "(", ">", "<"} {
		t.Run("after "+after, func(t *testing.T) {
			t.Parallel()
			bothMasked(t, Config{}, first+after, first, first, []string{kind})
			bothMasked(t, Config{}, first+after+second, first, second, []string{kind, kind})
		})
	}
	for _, before := range []string{"<", ";", "/", "|"} {
		t.Run("before "+before, func(t *testing.T) {
			t.Parallel()
			bothMasked(t, Config{}, "x"+before+first, first, first, []string{kind})
		})
	}
}

// curlWith is a curl command with a made-up password; tail tells them apart.
func curlWith(flag, tail string) (command, password string) {
	password = j("Zq7w", "Vx3n", "Rk9t", tail)
	return j("cu", "rl ", flag, " admin:", password, " https://example.com/a"), password
}

// covers: A3
func TestSeveralCurlPasswordsOnALine(t *testing.T) {
	t.Parallel()
	const kind = "curl-auth-user"
	a, first := curlWith("-u", "Ab2c")
	b, second := curlWith("--user", "Xy5d")
	c, third := curlWith("-u", "Mn8e")
	for name, line := range map[string]string{
		"and": a + " && " + b, "semicolon": a + "; " + b, "one command": j("cu", "rl -u ", "admin", ":", first, " -u ", "admin", ":", second, " x"),
		"last one a placeholder": a + "; " + b + "; " + j("cu", "rl -u user:", "password x"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bothMasked(t, Config{}, line, first, second, []string{kind, kind})
		})
	}
	bothMasked(t, Config{}, a+"; "+b+"; "+c, first, third, []string{kind, kind, kind})
}

// Existing behaviour: a "+" and a few digits are no number, so a hyphen behind
// them still joins what follows to them.
func TestNoCardBehindShortPlusDigits(t *testing.T) {
	t.Parallel()
	if got := scanKinds(t, Config{}, j("x+12", "-")+besideCard("")); len(got) > 0 {
		t.Errorf("got %v, want none", got)
	}
}

// Existing behaviour: a project pattern that consumes the separator on both
// sides of its value finds the value behind the shared one too.
func TestProjectPatternSharedBoundary(t *testing.T) {
	t.Parallel()
	cfg := Config{ExtraPatterns: []string{`(?:^|,)(ACC-\d{6})(?:,|$)`}}
	const first, second = "ACC-000123", "ACC-000456"
	bothMasked(t, cfg, first+","+second, first, second, []string{"project-pattern", "project-pattern"})
}

// Existing behaviour: digits that start with 86 and are refused as a number
// take the real number behind them along no more than other digits do.
func TestPhoneAfterRejectedLead(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"country code":           j("86 ", "150 ") + mobile(),
		"country code, hyphens":  j("86-", "150-") + mobile(),
		"country code with plus": j("+86 ", "150 ") + mobile(),
	} {
		if n := phoneHits(t, line); n != 1 {
			t.Errorf("%s: %d phone hit(s), want 1", name, n)
		}
	}
}
