package privguard

import (
	"strings"
	"testing"
)

// The halves of the time zone names of these tests. No full name is written
// out: a half may well be a word of somebody's words list.
var (
	zoneContinent = j("Eu", "rope")
	zoneCity      = j("Lis", "bon")
	zoneName      = zoneContinent + "/" + zoneCity
)

const termMark = "[redacted:owner-literal]"

func TestTermInsideTimeZoneName(t *testing.T) {
	// covers: A1
	t.Parallel()
	salta := j("Amer", "ica") + "/" + j("Argen", "tina") + "/" + j("Sal", "ta")
	prince := j("Amer", "ica") + "/" + j("Port-au-", "Prince")
	gmt := j("E", "tc") + "/" + j("GM", "T+8")
	for name, c := range map[string]struct{ word, line string }{
		"city":             {zoneCity, "tz = " + zoneName},
		"city, lower word": {strings.ToLower(zoneCity), `{"tz": "` + zoneName + `"}`},
		"continent":        {zoneContinent, zoneName},
		"three parts":      {j("Argen", "tina"), "zone: " + salta + "."},
		"hyphens":          {j("Prin", "ce"), "(" + prince + ")"},
		"plus":             {j("GM", "T"), "TZ=" + gmt},
		"after zoneinfo":   {zoneCity, "/usr/share/zoneinfo/" + zoneName},
		"beside Chinese":   {zoneCity, "时区" + zoneName + "时间"},
		"added line":       {zoneCity, "+" + zoneName},
		"twice":            {zoneCity, zoneName + "," + zoneName},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := masked(t, c.word, c.line); got != c.line {
				t.Errorf("%q in %q: got %q, want it unchanged", c.word, c.line, got)
			}
		})
	}
}
