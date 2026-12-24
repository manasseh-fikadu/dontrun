package dontrun

import (
	"slices"
	"strings"
)

// Helpers shared by checks: picking the line to show and path tests.

// suspiciousRe is text that fetches, decodes or spawns something. A command
// that matches is more telling than one that doesn't, so checks use it to raise
// severity or to choose which line to show.
var suspiciousRe = newRe(
	`curl|wget|Invoke-WebRequest|\biwr\b|Invoke-Expression|\biex\b|https?://|base64|\beval\b|`+
		`\|\s*(ba|z|da)?sh\b|cmd(\.exe)?\b|powershell|python[0-9.]*\s+-c|\bnode\s+-e|`+
		`\bexec\(|__import__|\bsocket\b|subprocess|os\.system|os\.popen|child_process|`+
		`urllib|requests\.(get|post)|fromCharCode|\\x[0-9a-f]{2}`, "i")

// pySuspiciousRe is Python calls that run commands, fetch, or decode hidden
// code. Plain URLs are left out: every setup.py has one in its metadata.
// subprocess counts only as a call (or an import under another name), since
// `import subprocess` alone runs nothing and many build scripts have it.
var pySuspiciousRe = newRe(
	`os\.system|os\.popen|os\.exec|subprocess\.\w+\s*\(|getattr\(\s*subprocess\b|`+
		`import\s+subprocess\s+as\b|`+
		`\b(Popen|check_output|check_call|getoutput|getstatusoutput)\(|pty\.spawn|\bexec\(|`+
		`\beval\(|__import__|\bsocket\b|urlopen|urllib\.request|requests\.(get|post)|httpx\.|`+
		`b64decode|marshal\.loads|zlib\.decompress|codecs\.decode|\bcompile\(|curl|wget`, "")

var rawIPURLRe = newRe(`\b[a-z][\w+.-]*://\d{1,3}(\.\d{1,3}){3}\b`, "i")

func suspicious(text string) bool  { return suspiciousRe.matches(text) }
func hasRawIPURL(text string) bool { return rawIPURLRe.matches(text) }

// Folders that hold installed third-party code. Install scripts and test files
// in there belong to dependencies, not to the project being scanned.
var vendorDirs = []string{"node_modules", "site-packages", "dist-packages", "bower_components"}

// Build caches and tool state: never project config, and often huge.
var cacheDirs = []string{
	".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", "target", ".venv",
	"venv", ".tox", ".nox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__",
}

// Folders that hold tests and test data. A rule may drop a warning here, never
// a critical finding: npm test and pytest do run code in these folders.
var testDirs = []string{
	"test", "tests", "__tests__", "spec", "testing", "e2e", "fixtures", "__fixtures__",
	"testdata", "test-pages", "vcr_cassettes", "cassettes",
}

// folders are the names of the folders that hold path.
func folders(path string) []string {
	parts := strings.Split(path, "/")
	return parts[:len(parts)-1]
}

func inDir(path string, dirs []string) bool {
	return slices.ContainsFunc(folders(path), func(p string) bool { return slices.Contains(dirs, p) })
}

func isVendored(path string) bool { return inDir(path, vendorDirs) }
func inCacheDir(path string) bool { return inDir(path, cacheDirs) }
func isTestPath(path string) bool { return inDir(strings.ToLower(path), testDirs) }

func basename(path string) string { return path[strings.LastIndexByte(path, '/')+1:] }

// parent is the folder holding path, as a prefix ending in /, or "" at the root.
func parent(path string) string { return path[:strings.LastIndexByte(path, '/')+1] }

// pickLine chooses the line to show: the first suspicious one, else the first
// that isn't a comment. The number is 0 if there's neither.
func pickLine(text string) (int, string) {
	number, snippet := 0, ""
	for i, line := range splitlines(text) {
		line = strip(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if suspicious(line) {
			return i + 1, line
		}
		if number == 0 {
			number, snippet = i+1, line
		}
	}
	return number, snippet
}

// findLine is the 1-based number of the first line that contains needle, or 0.
func findLine(text, needle string) int { return findLineFrom(text, needle, 1) }

func findLineFrom(text, needle string, start int) int {
	for i, line := range splitlines(text) {
		if i+1 >= start && strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 0
}

// orLine is the first line number that isn't 0.
func orLine(lines ...func() int) int {
	for _, line := range lines {
		if n := line(); n > 0 {
			return n
		}
	}
	return 0
}
