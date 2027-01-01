package privguard

import (
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
)

// countZones makes the scanners of zones count what they look up.
func countZones(zones *zoneNames) func() map[string]int {
	var mu sync.Mutex
	asked := map[string]int{}
	lookup := zones.lookup
	zones.lookup = func(name string) bool {
		mu.Lock()
		defer mu.Unlock()
		asked[name]++
		return lookup(name)
	}
	return func() map[string]int { return asked }
}

func TestTimeZoneLookupIsBounded(t *testing.T) {
	// covers: A5
	t.Parallel()
	words := []string{zoneCity, zoneContinent}
	sc, err := New(Config{Literals: words})
	if err != nil {
		t.Fatal(err)
	}
	asked := countZones(sc.zones)

	// No word is hit: nothing is asked, whatever names there are.
	other := j("As", "ia") + "/" + j("Tok", "yo")
	sc.ScanText("t", strings.Repeat(other+" ./"+other+"\n", 50))
	if got := asked(); len(got) != 0 {
		t.Errorf("without a hit: looked up %v", got)
	}

	// Many hits of two words, lines and passes: one lookup of each name.
	nowhere := zoneContinent + "/" + j("Nowhere", "ville")
	text := strings.Repeat(zoneName+" "+zoneName+" "+nowhere+"\n", 50)
	sc.ScanText("t", text)
	sc.Redact(text)
	if want := map[string]int{zoneName: 1, nowhere: 1}; !maps.Equal(asked(), want) {
		t.Errorf("looked up %v, want %v", asked(), want)
	}
}

// A check makes several scanners; they ask once between them.
func TestTimeZoneLookupIsBoundedAcrossAPush(t *testing.T) {
	t.Parallel()
	r := pushRepo(t, map[string]string{"a.txt": "one\n"})
	r.git("checkout", "-q", "-b", "work")
	// The path of a file, its content and the commit message hold the name.
	r.commit("use "+zoneName, noreplyAddr, map[string]string{zoneDir + zoneName: "tz = " + zoneName + "\n"})
	for name, check := range map[string]func(*zoneNames) error{
		"push": func(zones *zoneNames) error {
			return r.push(PushCheck{Terms: []string{zoneCity}, Types: []string{zoneCity}, zones: zones},
				r.line("refs/heads/work", zeroID))
		},
		"publication": func(zones *zoneNames) error {
			_, err := PublicationCheck{Terms: []string{zoneCity}, zones: zones}.Check(t.Context(), r.dir)
			return err
		},
	} {
		zones := newZoneNames()
		asked := countZones(zones)
		if err := check(zones); err != nil {
			var refused *Refusal
			if !errors.As(err, &refused) || len(termPlaces(refused.Findings)) > 0 {
				t.Errorf("%s: %v", name, err)
			}
		}
		if want := map[string]int{zoneName: 1}; !maps.Equal(asked(), want) {
			t.Errorf("%s: looked up %v, want %v", name, asked(), want)
		}
	}
}
