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
var scaledAssetRE = regexp.MustCompile(`^[0-9]{1,2}x?\.(?:` + strings.Join(AssetExts(), "|") + `)$`)

// AssetExts are the extensions ScaledAsset takes for those of a file.
func AssetExts() []string { return []string{"png", "jpg", "jpeg", "gif", "webp", "svg", "tf"} }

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
	for {
		m := browserVersionRE.FindStringSubmatchIndex(line)
		if m == nil {
			return line
		}
		line = line[:m[3]] + strings.Repeat("x", m[4]-m[3]) + line[m[4]:]
	}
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
