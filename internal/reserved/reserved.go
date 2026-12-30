// Package reserved lists the names that name nothing real, so that an address
// or a host of one passes. The exam of selftest pins the lists: a name more or
// less in them fails it.
package reserved

// Hosts are whole host names.
func Hosts() []string { return []string{"host.docker.internal"} }

// Suffixes are last labels, the label alone included: RFC 2606 and RFC 6761.
func Suffixes() []string { return []string{"localhost", "example", "test", "invalid"} }

// Domains are domains, their subdomains included: RFC 2606.
func Domains() []string { return []string{"example.com", "example.net", "example.org"} }
