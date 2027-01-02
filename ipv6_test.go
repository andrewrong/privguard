package privguard

import (
	"strings"
	"testing"
)

// The addresses of these tests are made up: a benchmarking range, a private
// one of all f and a link-local one. None is written out whole.
var (
	v6Global = j("2001:2:", ":a1")
	v6ULA    = j("fdff:ffff:", "ffff::1")
	v6Link   = j("fe80:", ":aaaa:bbbb")
	v6Full   = j("2001:0002:0000:0000:", "0000:0000:0000:00a1")
)

// ipv6Findings are the ipv6 findings of one line of text.
func ipv6Findings(line string) int {
	n := 0
	for _, f := range defaultScanner().ScanText("t", line) {
		if f.Kind == "ipv6" && f.Rule == RuleIdentity {
			n++
		}
	}
	return n
}

// covers: A1
func TestIPv6Refused(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"global":          "server " + v6Global + " answers",
		"private":         "server " + v6ULA,
		"link-local":      v6Link + " is up",
		"upper case":      "server " + strings.ToUpper(v6ULA),
		"full form":       "server " + v6Full,
		"brackets, port":  "http://[" + v6Global + "]:8080/x",
		"zone":            "ping " + v6Link + "%en0",
		"after a label":   "ip:" + v6Global,
		"hex label":       "add:" + v6Global,
		"two labels":      "host:ip:" + v6ULA,
		"quoted label":    `{"ip":` + v6ULA + `}`,
		"end of sentence": "It is " + v6Global + ".",
		"comma":           v6Global + ", then",
		"colon":           "from " + v6Global + ": refused",
		"double dot":      "see " + v6Global + "...",
		"after Chinese":   "地址" + v6Global + "。",
		"assigned":        "HOST=" + v6ULA,
		"escaped newline": `h=\n` + v6ULA,
		"dotted tail":     j("2001:2:", ":192.0.2.7"),
		"prefix":          v6Global + "/64",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if n := ipv6Findings(line); n != 1 {
				t.Errorf("%q: %d ipv6 findings, want 1", line, n)
			}
		})
	}
}

// covers: A2
func TestIPv6Allowed(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		line string
		want int
	}{
		"loopback":                   {"dial [::1]:8080", 0},
		"unspecified":                {"listen on [::]:80", 0},
		"documentation":              {"server 2001:db8::1 and 2001:DB8:ffff::2", 0},
		"second documentation range": {"server 3fff::1 and 3fff:fff:ffff::1", 0},
		"behind it":                  {"server " + j("3fff:1000:", ":1"), 1},
		"beside the first range":     {"server " + j("2001:db9:", ":1"), 1},
		"loopback interface":         {"fe80::1%lo0 and FE80::1", 0},
		"invented, private":          {"host fd00::5", 0},
		"invented, global":           {"host 2001:db9::1:1", 0},
		"written in full":            {"host fd00:0000:0000:0000:0000:0000:0000:0005", 0},
		"next to fe80 one":           {"host " + j("fe80:", ":2"), 1},
		"next to fd00 five":          {"host " + j("fd00:", ":6"), 1},
		"next to the global one":     {"host " + j("2001:db9:", ":1:2"), 1},
		"public resolver":            {"nameserver " + j("2606:4700:4700:", ":1111"), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if n := ipv6Findings(c.line); n != c.want {
				t.Errorf("%q: %d ipv6 findings, want %d", c.line, n, c.want)
			}
		})
	}
}

// covers: A4
func TestIPv6Networks(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		line string
		want int
	}{
		"global unicast":  {"allow 2000::/3", 0},
		"unique local":    {`"fc00::/7",`, 0},
		"link-local":      {"fe80::/10.", 0},
		"at the limit":    {"route 2001:2::/32", 0},
		"too long":        {"route " + j("2001:2:", ":/48"), 1},
		"one household":   {"route " + j("2001:2:0:1:", ":/64"), 1},
		"longer than 32":  {"route " + j("2001:2:", ":/33"), 1},
		"host bits set":   {"addr " + j("2001:2:", ":1/32"), 1},
		"a URL path":      {"http://x/" + j("2001:2:", ":/32/logs"), 1},
		"a whole address": {j("2001:2:", ":/128"), 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if n := ipv6Findings(c.line); n != c.want {
				t.Errorf("%q: %d ipv6 findings, want %d", c.line, n, c.want)
			}
		})
	}
}

// covers: A3
func TestIPv6NotAnAddress(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab:cd:ef:01:", 4) + "23:45:67:89"
	for name, line := range map[string]string{
		"scope":                              "std::vector<int> x; Foo::add(); fd::read()",
		"scope of hex words":                 "Dead::beef cafe::babe feed::face",
		"pseudo element":                     "a::after, div::before { content: '::' }",
		"module path":                        "use crate::db::add::Row;",
		"slice":                              "x[::2] y[1::2] z[10::5]",
		"slice that reads as global unicast": "rows[2000::3] = f(a)[3000::2]",
		"times":                              "12:34:56 and 2026-01-02T03:04:05.678 for 1:02:03:04",
		"hardware address":                   "ether 00:1a:2b:3c:4d:5e brd ff:ff:ff:ff:ff:ff",
		"hash":                               "fingerprint " + hash,
		"eight bytes":                        "id fd:00:11:22:33:44:55:66",
		"labelled hash":                      "MD5:" + hash[:47],
		"part of a word":                     "x" + v6Global + " and " + v6Global + "_id",
		"longer group":                       j("2001:2:", ":1abcd"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if n := ipv6Findings(line); n != 0 {
				t.Errorf("%q: %d ipv6 findings, want 0", line, n)
			}
		})
	}
}

// covers: A5
func TestIPv6Redact(t *testing.T) {
	t.Parallel()
	const mark = "[redacted:ipv6]"
	for name, c := range map[string]struct{ line, want string }{
		"global":      {"server " + v6Global + " up", "server " + mark + " up"},
		"full form":   {v6Full, mark},
		"upper case":  {strings.ToUpper(v6ULA) + ".", mark + "."},
		"label":       {"ip:" + v6ULA, "ip:" + mark},
		"zone":        {"ping " + v6Link + "%en0.", "ping " + mark + "."},
		"brackets":    {"[" + v6Link + "%en0]:443", "[" + mark + "]:443"},
		"prefix":      {v6Global + "/64", mark + "/64"},
		"dotted tail": {j("2001:2:", ":10.", "1.2.3"), mark},
		"two":         {v6Global + "," + v6ULA, mark + "," + mark},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := Redact(c.line); got != c.want {
				t.Errorf("%q: got %q, want %q", c.line, got, c.want)
			}
		})
	}
}
