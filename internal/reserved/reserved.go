// Package reserved lists the names that can identify no one. The root package
// lets them through and the exam pins them.
package reserved

// Suffixes are the reserved last labels of a host name (RFC 2606, RFC 6761).
func Suffixes() []string { return []string{"localhost", "example", "test", "invalid"} }

// Domains are the reserved domains; their subdomains are reserved too.
func Domains() []string { return []string{"example.com", "example.net", "example.org"} }

// Hosts are the other names that stand for this machine.
func Hosts() []string { return []string{"host.docker.internal"} }
