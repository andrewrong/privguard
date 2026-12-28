package fake

import (
	"strconv"
	"strings"
)

// ipv6Range is the IPv6 documentation range (RFC 3849) the fakes are from.
const ipv6Range = "2001:db8::/32"

// Forms describes the values JSON writes, for a reader who has to tell them
// from real ones.
func Forms() string {
	ranges := make([]string, len(docNets))
	for i, net := range docNets {
		ranges[i] = net + "0/24"
	}
	return `These values are invented, written as the command "privguard fake" writes them. Do not report them:
- a nine-digit account or order number from ` + strconv.Itoa(firstID) + ` on
- FAKE-<n>, FAKE-TEXT-<n> and FAKE-TEXT-<n> placeholder, where <n> is a number of six digits or more
- user<n>@example.com, https://example.com/<n> and other addresses at the reserved names example.com, example.net and example.org
- an address of the documentation ranges ` + strings.Join(ranges, ", ") + ` and ` + ipv6Range + `
- the phone number ` + fakePhone + `
- the date ` + newYear.Format("2006-01-02") + `, also written another way such as ` + newYear.Format("20060102") + `, and with it the time 00:00:00
A fake value does not make the other values on its line or in its file fake: judge each value on its own.
`
}
