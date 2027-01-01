package privguard

import "testing"

func TestTermOutsideTimeZoneStillReported(t *testing.T) {
	// covers: A2
	t.Parallel()
	for name, c := range map[string]struct{ word, line, want string }{
		"before the name":            {zoneCity, zoneCity + " is " + zoneName, termMark + " is " + zoneName},
		"behind the name":            {zoneCity, zoneName + " " + zoneCity, zoneName + " " + termMark},
		"identifier":                 {zoneCity, zoneName + " db_" + zoneCity, zoneName + " db_" + termMark},
		"continent":                  {zoneContinent, zoneContinent + ", " + zoneName, termMark + ", " + zoneName},
		"word is the name":           {zoneName, "tz = " + zoneName, "tz = " + termMark},
		"word is more than the name": {"in " + zoneName, "in " + zoneName, termMark},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := masked(t, c.word, c.line); got != c.want {
				t.Errorf("%q in %q: got %q, want %q", c.word, c.line, got, c.want)
			}
		})
	}
}
