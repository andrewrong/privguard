package fake_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/andrewrong/privguard/fake"
)

func TestCheckRefusesNearMisses(t *testing.T) {
	// covers: A4
	t.Parallel()
	// Each value only looks like one that is written. The field is "v" unless
	// the kind of field is the point.
	for _, c := range []struct{ field, value string }{
		{"id", `"FAKE-12345678"`}, {"id", `"FAKE-12345"`}, {"id", `"FAKE-012345"`},
		{"v", `"FAKE-123456"`}, {"id", `"FAKE-TEXT-123456"`},
		{"v", `"FAKE-TEXT-12345678"`}, {"v", `"FAKE-TEXT-123456 placeholder"`},
		{"password", `"FAKE-TEXT-123456"`}, {"password", `"2000-01-01"`}, {"password", `"500"`},
		{"v", `"user12345678@example.com"`}, {"v", `"https://example.com/1234567890"`},

		{"v", `"` + j("192.0.", "3.1") + `"`}, {"v", `"192.0.2.0"`}, {"v", `"192.0.2.255"`}, {"v", `"192.0.2.81234567"`},
		{"v", `"192.0.2.07"`}, {"v", `"2001:db9::1:1"`}, {"v", `"2001:db8:::::"`}, {"v", `"2001:db8:zq"`},
		{"v", `"2001:db8:1234:5678:9abc:def0:1234:5678"`}, {"v", `"2001:db8::1234:0:1"`}, {"v", `"2001:db8::5"`},
		{"v", `"2001:db8::1:1%zq"`}, {"v", `"2001:DB8::1:1"`},

		{"id", `990000000`}, {"id", `9900000001`}, {"id", `99000001`}, {"id", `471`},
		{"id", `"471"`}, {"id", `"990000001"`}, {"id", `"20000101"`},

		{"v", `12`}, {"v", `1234`}, {"v", `5000000`}, {"v", `5e300`}, {"v", `-500`}, {"v", `100.0`},
		{"v", `12.50`}, {"v", `0.0005`}, {"v", `990000001`},
		{"v", `"12"`}, {"v", `"5,000"`}, {"v", `"+500"`}, {"v", `"` + j("137", "00000000") + `"`},
		{"v", `"0e81234567"`}, {"v", `0e81234567`},

		{"v", `"2000-01-02"`}, {"v", `"2031-01-01"`}, {"v", `"00:00:01"`},
	} {
		data, err := json.Marshal(map[string]json.RawMessage{c.field: json.RawMessage(c.value)})
		if err != nil {
			t.Fatal(err)
		}
		if got := refused(t, string(data), fake.Options{}); !slices.Equal(got, []string{"$." + c.field}) {
			t.Errorf("%s %s: problems %q", c.field, c.value, got)
		}
	}
}
