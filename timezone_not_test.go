package privguard

import (
	"strings"
	"testing"
)

func TestNotATimeZoneStillReported(t *testing.T) {
	// covers: A3
	t.Parallel()
	// Nowhere is no city, and the city is not on that continent.
	nowhere := zoneContinent + "/" + j("Nowhere", "ville")
	elsewhere := j("As", "ia") + "/" + zoneCity
	wrongEnd := zoneContinent + "/" + j("Lis", "boN")
	wrongInside := j("EuR", "ope") + "/" + zoneCity
	wrongFirst := zoneContinent + "/" + strings.ToLower(zoneCity)
	for name, c := range map[string]struct{ word, line string }{
		"no such city":                  {zoneContinent, nowhere},
		"no such pair":                  {zoneCity, elsewhere},
		"case, last letter":             {zoneContinent, wrongEnd},
		"case, inside":                  {zoneCity, wrongInside},
		"case, lower city":              {zoneContinent, wrongFirst},
		"all lower case":                {zoneCity, strings.ToLower(zoneName)},
		"four parts":                    {zoneCity, j("A", "a/") + j("B", "b/") + zoneName},
		"letter before":                 {zoneContinent, "x" + zoneName},
		"letter after":                  {zoneContinent, zoneName + "x"},
		"foreign letter":                {zoneContinent, zoneName + "é"},
		"digit before":                  {zoneCity, "2" + zoneName},
		"digit after":                   {zoneContinent, zoneName + "2"},
		"underscore before":             {zoneCity, "_" + zoneName},
		"underscore after":              {zoneContinent, zoneName + "_id"},
		"hyphen before":                 {zoneCity, "-" + zoneName},
		"hyphen after":                  {zoneContinent, zoneName + "-x"},
		"slash before":                  {zoneCity, "/" + zoneName},
		"slash after":                   {zoneContinent, zoneName + "/"},
		"path before":                   {zoneCity, "data/" + zoneName},
		"dot and letter":                {zoneCity, zoneName + ".json"},
		"letter and dot":                {zoneContinent, "x." + zoneName},
		"not zoneinfo":                  {zoneCity, "myzoneinfo/" + zoneName},
		"after a line break as written": {zoneContinent, `\n` + zoneName},
		"percent-encoded":               {zoneCity, zoneContinent + "%2F" + zoneCity},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := masked(t, c.word, c.line); !strings.Contains(got, termMark) {
				t.Errorf("%q in %q: got %q, want it reported", c.word, c.line, got)
			}
		})
	}
}
