// Package lookalike knows the shapes that only look like an address: versions
// in a User-Agent, names of source files and of scaled images. The scanner and
// the faker of plain text read them the same way.
package lookalike

import (
	"regexp"
	"strings"
)

// scaledAssetRE is what follows "@" in a scaled or versioned file name
// ("@2x.png", "@1.tf"): not a mail domain.
var scaledAssetRE = regexp.MustCompile(`^[0-9]{1,2}x?\.(?:png|jpe?g|gif|webp|svg|tf)$`)

// ScaledAsset reports whether domain, what follows an "@", is the end of a
// scaled or versioned file name.
func ScaledAsset(domain string) bool { return scaledAssetRE.MatchString(domain) }

// browserVersionRE is a four-part version after a browser's User-Agent product
// token. The token stands alone (not part of a longer word, host or URL
// path) and nothing such as a port follows the version.
var browserVersionRE = regexp.MustCompile(`((?:^|[\s"'\x60(;])(?:Chrome|HeadlessChrome|Chromium|CriOS|Edg|EdgA|OPR)/)` +
	`\d{1,3}(?:\.\d{1,3}){3}($|[\s"'\x60);,\\])`)

// MaskBrowserVersions replaces each such version with as many "x".
func MaskBrowserVersions(line string) string {
	var out []byte
	// A search goes on from the separator behind a version, which may be the
	// one in front of the next product.
	for from := 0; ; {
		m := browserVersionRE.FindStringSubmatchIndex(line[from:])
		if m == nil {
			break
		}
		if out == nil {
			out = []byte(line)
		}
		for i := from + m[3]; i < from+m[4]; i++ {
			out[i] = 'x'
		}
		from += m[4]
	}
	if out == nil {
		return line
	}
	return string(out)
}

// fileExts are source and config extensions whose "name.ext:NN" form is a
// file:line reference. Where an extension is also a real ccTLD (.md, .sh,
// .py, .rs, .cs, .pl), the file reference wins: docs cite such files far more
// often than they name hosts under those TLDs.
var fileExts = map[string]bool{
	"go": true, "mod": true, "sum": true, "md": true, "txt": true, "sql": true, "sh": true, "bash": true, "zsh": true,
	"yaml": true, "yml": true, "json": true, "jsonl": true, "toml": true, "proto": true,
	"html": true, "css": true, "scss": true, "sass": true, "less": true,
	"js": true, "mjs": true, "cjs": true, "jsx": true, "ts": true, "tsx": true, "mts": true, "cts": true,
	"vue": true, "svelte": true,
	"py": true, "rb": true, "rs": true, "kt": true, "kts": true, "swift": true, "java": true, "scala": true,
	"c": true, "h": true, "cc": true, "cpp": true, "hpp": true, "cs": true, "php": true, "pl": true,
	"lua": true, "dart": true, "ex": true, "exs": true,
}

// SourceFile reports whether a dotted name ends in such an extension.
func SourceFile(name string) bool {
	i := strings.LastIndexByte(name, '.')
	return i >= 0 && fileExts[strings.ToLower(name[i+1:])]
}

// lineExts are further extensions that a cited line has. Some are country
// domains too, so only FileLine knows them: the faker of plain text still takes
// a dotted name that ends in one for a host.
var lineExts = map[string]bool{"tf": true, "tfvars": true, "gradle": true, "lock": true, "conf": true, "xml": true, "mm": true}

// FileLine reports whether name, in front of ":NN", cites a line of a file:
// a source file, one of the further extensions, or a variant of a file that is
// known without one ("Dockerfile.prod").
func FileLine(name string) bool {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return false
	}
	return SourceFile(name) || lineExts[strings.ToLower(name[i+1:])] || name[:i] == "Dockerfile" || name[:i] == "Makefile"
}
