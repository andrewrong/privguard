package privguard

import (
	"bytes"
	"path"
	"strings"
)

// MaxFileBytes is the P3 size limit for one file (1 MiB).
const MaxFileBytes = 1 << 20

// kindNewType is the finding of a file type that is neither listed nor tracked.
const kindNewType = "file-type-not-allowed"

// Size caps of the small non-screenshot assets P3 lets through.
const (
	MaxImageBytes = 64 << 10  // images
	MaxMediaBytes = 256 << 10 // audio and fonts
)

func allowedExts() map[string]bool {
	return map[string]bool{
		".go": true, ".mod": true, ".sum": true, ".md": true, ".yaml": true, ".yml": true,
		".json": true, ".jsonl": true, ".sql": true, ".rb": true, ".txt": true, ".toml": true,
		".sh": true, ".html": true, ".css": true, ".js": true, ".ts": true, ".tsx": true, ".tmpl": true,
		// Source code and plain text configuration. Types that often hold
		// exported data (xml, csv, tsv, ipynb, pdf, log, ndjson) stay out.
		".py": true, ".pyi": true, ".rs": true, ".swift": true, ".java": true, ".kt": true, ".kts": true,
		".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true, ".m": true, ".mm": true,
		".cs": true, ".php": true, ".pl": true, ".lua": true, ".scala": true, ".dart": true,
		".jsx": true, ".mjs": true, ".cjs": true, ".vue": true, ".svelte": true, ".scss": true, ".less": true,
		".graphql": true, ".proto": true, ".tf": true, ".gradle": true, ".cmake": true, ".mk": true,
		".bash": true, ".zsh": true, ".fish": true, ".ps1": true, ".bat": true, ".vim": true, ".el": true,
		".lock": true, ".plist": true, ".ini": true, ".cfg": true, ".conf": true, ".rst": true, ".adoc": true,
	}
}

func allowedBases() map[string]bool {
	return map[string]bool{
		"Makefile": true, "LICENSE": true, "CODEOWNERS": true, "Dockerfile": true,
		".gitignore": true, ".gitattributes": true, ".editorconfig": true,
		".python-version": true, ".rgignore": true, ".keep": true, ".gitkeep": true,
		".gitmodules": true, ".dockerignore": true, "go.work": true,
	}
}

// forbiddenExts are rejected even if someone adds them to the allowlist: keys,
// databases, unscaled photos and archives. Small assets are the exception.
func forbiddenExts() map[string]bool {
	return map[string]bool{
		".db": true, ".sqlite": true, ".sqlite3": true, ".pem": true, ".key": true, ".p12": true,
		".pfx": true,
		".bmp": true, ".heic": true, ".zip": true, ".tar": true, ".gz": true,
		".tgz": true, ".bz2": true, ".xz": true, ".7z": true, ".rar": true, ".exe": true,
		".dll": true, ".so": true, ".dylib": true, ".a": true, ".o": true,
	}
}

func magics() [][]byte {
	return [][]byte{
		[]byte("\x7fELF"),
		{0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, // Mach-O
		{0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe},
		{0xca, 0xfe, 0xba, 0xbe}, // Mach-O universal
	}
}

// checkFileKnown applies P3 to one file: file type, size and binary content.
// A name without a dot has no type to refuse: its content decides.
// The directory part of name is ignored on purpose (no path exemptions).
// known holds the extensions already tracked in the project at
// the scan base, and the types the caller added: a project's existing file types are its own allowlist; a new type is still
// refused.
// Forbidden types stay forbidden whatever the project tracks.
func checkFileKnown(name string, content []byte, known map[string]bool) []Finding {
	var out []Finding
	add := func(kind string) { out = append(out, Finding{Rule: RuleFiles, Kind: kind, File: name}) }
	base := path.Base(strings.ReplaceAll(name, `\`, "/"))
	ext := strings.ToLower(path.Ext(base))
	caps := assetCaps()
	limit, isAsset := caps[ext]
	switch {
	case envTemplate(base):
	case envFile(base):
		add("forbidden-file")
	case isAsset:
		if screenshotName(name) || len(content) > limit {
			add("forbidden-file")
		}
	case forbiddenExts()[ext]:
		add("forbidden-file")
	case ext != "" && !allowedExts()[ext] && !allowedBases()[base] && !strings.HasPrefix(base, "Dockerfile.") && !known[ext] && !known[base]:
		add(kindNewType)
	}
	if len(content) > MaxFileBytes {
		add("too-large")
	}
	switch {
	case isAsset && isProgram(content): // a program is not an asset by its name
		add("binary")
	case !binaryAsset(ext) && isBinary(content):
		add("binary")
	}
	return out
}

// isProgram reports the header of a native program. MZ, that of a PE file,
// counts for the asset types only: see isBinary.
func isProgram(b []byte) bool {
	return hasMagic(b) || bytes.HasPrefix(b, []byte("MZ"))
}

// A PE file starts with MZ and always has NUL bytes in its header, so the NUL
// check below covers it without rejecting text that merely starts with MZ.
func isBinary(b []byte) bool {
	if hasMagic(b) {
		return true
	}
	head := b
	if len(head) > 8000 {
		head = head[:8000]
	}
	return bytes.IndexByte(head, 0) >= 0
}

func hasMagic(b []byte) bool {
	for _, m := range magics() {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return false
}
