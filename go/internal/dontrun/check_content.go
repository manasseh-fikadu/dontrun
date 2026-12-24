package dontrun

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// Patterns in file contents: downloads piped to a shell, code that runs what it
// fetched, hidden or encoded code, known indicators, and files that lie about
// their type.
//
// The rules and their sources are described in src/dontrun/checks/content.py.
// Positions are byte offsets here. Lengths that a rule compares or prints are
// in characters, as in Python.

// Files bigger than this only get the cheap checks: hashes and indicators.
const maxPatternSize = 2 * 1024 * 1024

var codeExt = []string{
	".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".py",
	".pyw", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".rb",
	".pl", ".php", ".go", ".lua", ".html", ".htm",
}

var docExt = []string{".md", ".markdown", ".mdx", ".rst", ".txt", ".adoc", ".org"}

var lockfiles = []string{
	"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
	"bun.lockb", "uv.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "Cargo.lock", "go.sum",
	"composer.lock", "Gemfile.lock",
}

// Build output, where minified bundles legitimately use eval and long lines.
var buildDirs = []string{"dist", "build", "out", ".next", ".nuxt", ".svelte-kit", "coverage"}

var (
	minified = newRe(`\.min\.(js|mjs|cjs|css)$|\.map$|\.bundle\.js$`, "")

	// Where installers legitimately pipe a download into a shell.
	buildFile = newRe(`(^|/)(Dockerfile[^/]*|[^/]*\.dockerfile|Containerfile|Makefile|[^/]*\.mk|Justfile|`+
		`Jenkinsfile|\.gitlab-ci\.yml|[^/]*\.ya?ml|[^/]*\.toml)$`, "")

	downloadExecRe = newRe(
		`\b(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|;]*\|\s*(sudo\s+(-\S+\s+)*)?`+
			`((ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|cmd(\.exe)?|powershell|pwsh|iex)\b`+
			`|\b(ba|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b`+
			`|\bsh\s+<\(\s*(curl|wget)\b`, "i")
	// Group 3 is the object and group 4 the attribute read from it.
	remoteEvalRe = newRe(`\b(eval|Function)\s*\(\s*(await\s+)?([\w$.\[\]'"]{0,60})`+
		`\.(data|body|responseText)\b`+
		`|\.then\(\s*(eval|Function)\s*\)`+
		`|(?<![.\w])(exec|eval)\s*\([^)\n]{0,80}\b(requests\.(get|post)|urlopen|httpx\.(get|post))\b`, "")
	pyDecode   = newRe(`\bbase64\s*\.\s*(b64decode|decodebytes|standard_b64decode)\s*\(`, "")
	pyExec     = newRe(`(?<![.\w])(exec|eval)\s*\(`, "")
	jsDecode   = newRe(`\batob\s*\(|Buffer\s*\.\s*from\s*\([^)]*['"]base64['"]`, "")
	jsExec     = newRe(`\beval\s*\(|\bnew\s+Function\s*\(`, "")
	base64Blob = newRe(`(?<![A-Za-z0-9+/,])[A-Za-z0-9+/]{200,}={0,2}`, "")
	codeWords  = newRe(`\b(require|eval|exec|import|function|child_process|subprocess|powershell|curl|wget|`+
		`socket|process\.env)\b|/bin/(ba)?sh|https?://`, "")
	mangledRe    = newRe(`\b_0x[a-f0-9]{4,6}\b`, "")
	hiddenRe     = newRe(`\S[ \t]{200,}(?=\S)|^[ \t]{300,}(?=\S)`, "m")
	bidiRe       = newRe(`[\u202a-\u202e\u2066-\u2069]`, "")
	powershellRe = newRe(`powershell[^\n]*\s-(EncodedCommand|enc|e)\s+[A-Za-z0-9+/=]{20,}`+
		`|IEX\s*\(\s*(New-Object\s+Net\.WebClient|Invoke-WebRequest|iwr)`+
		`|\(New-Object\s+Net\.WebClient\)\.Download(String|File)\s*\(`, "i")
	reverseShell = newRe(`\b(ba)?sh\s+-i\s+>&\s*/dev/(tcp|udp)/`+
		`|\bn(c|cat)\s+[^\n]*-e\s+/bin/(ba)?sh`+
		`|\bdef\s+(reverse_shell|rev_shell|connect_back|backdoor)\s*\(`, "i")
	pySocket = newRe(`socket\s*\.\s*socket\s*\(`, "")
	pyShell  = newRe(`pty\s*\.\s*spawn\s*\(|subprocess\.\w+\(\s*\[?\s*['"]/bin/(ba)?sh`, "")
	deadDrop = newRe(`api\.trongrid\.io|apilist\.tronscan|bsc-dataseed|api\.bscscan\.com|`+
		`eth_getTransactionByHash|getTransactionByHash|gettransactionbyid`, "i")
	// From GuardDog's threat-network-outbound-shady-links rule.
	shady = newRe(`(?<![\w-])(bit\.ly|ngrok\.io|ngrok-free\.(app|dev)|termbin\.com|localhost\.run|`+
		`webhook\.(site|cool)|oastify\.com|burpcollaborator\.(me|net)|trycloudflare\.com|`+
		`oast\.(pro|live|site|online|fun|me)|ply\.gg|pipedream\.net|dnslog\.cn|webhook-test\.com|`+
		`typedwebhook\.tools|beeceptor\.com|discord\.com/api/webhooks|transfer\.sh|filetransfer\.io|`+
		`sendspace\.com|paste\.ee|pastebin\.com|hastebin\.com|ghostbin\.site|api\.telegram\.org|`+
		`rentry\.co|ipinfo\.io|checkip\.dyndns\.org|jsonip\.com|ipify\.org|ifconfig\.me|`+
		`files\.catbox\.moe)\b`, "i")
	ipURL   = newRe(`\b[a-z][\w+.-]*://(\d{1,3}(?:\.\d{1,3}){3})\b`, "i")
	staging = newRe(`\b[a-z]+://[^\s'"<>]+?/(\d{2,5})/\1[mlw]\b`, "i")
)

var allIndicators = slices.Concat(iocDomains, iocAddresses, iocStrings)

var indicatorRe = sync.OnceValue(func() *Re {
	var values []string
	for _, i := range allIndicators {
		values = append(values, i.value)
	}
	slices.SortStableFunc(values, func(a, b string) int { return len(b) - len(a) })
	for i, value := range values {
		values[i] = `(?<![\w-])` + quoteMeta(refang(value)) + `(?![\w-])`
	}
	return newRe(strings.Join(values, "|"), "i")
})

var indicatorInfo = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for _, i := range allIndicators {
		out[strings.ToLower(refang(i.value))] = i.about
	}
	return out
})

func knownSample(digest string) string {
	for line := range strings.SplitSeq(testHook("DONTRUN_TEST_HASHES"), "\n") {
		if hash, about, _ := strings.Cut(line, "\t"); hash == digest {
			return about
		}
	}
	for _, h := range iocFileHashes {
		if h.value == digest {
			return h.about
		}
	}
	return ""
}

// Leading bytes of real fonts, images and other binary assets. An LFS pointer
// is checked separately.
var magic = map[string][]string{
	".woff":  {"wOFF"},
	".woff2": {"wOF2"},
	".ttf":   {"\x00\x01\x00\x00", "true", "OTTO", "ttcf"},
	".otf":   {"OTTO", "\x00\x01\x00\x00"},
	".ttc":   {"ttcf"},
	".png":   {"\x89PNG"},
	".jpg":   {"\xff\xd8\xff"},
	".jpeg":  {"\xff\xd8\xff"},
	".gif":   {"GIF87a", "GIF89a"},
	".ico":   {"\x00\x00\x01\x00", "\x00\x00\x02\x00"},
	".bmp":   {"BM"},
	".webp":  {"RIFF"},
	".pdf":   {"%PDF"},
	".glb":   {"glTF"},
	".wasm":  {"\x00asm"},
	// An ID3 tag, or the first byte of an MPEG frame header. Text can't start
	// with 0xFF, so this still catches code named .mp3.
	".mp3": {"ID3", "\xff"},
}

func isTyped(ext string) bool { return magic[ext] != nil || ext == ".svg" || ext == ".mp4" }

// realType reports whether the bytes are a real file of the type the extension names.
func realType(data []byte, ext string) bool {
	switch ext {
	case ".svg":
		// SVG is XML text: after a byte order mark and whitespace it starts
		// with a tag, an XML declaration or a comment.
		data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
		return bytes.HasPrefix(bytes.TrimLeft(data, asciiSpace), []byte("<"))
	case ".mp4":
		return isMP4(data)
	case ".webp":
		return isWebP(data)
	}
	return hasAnyPrefix(string(data[:min(len(data), 8)]), magic[ext]...)
}

func isWebP(data []byte) bool {
	return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
}

// isMP4 reports whether the bytes start with an MP4 box: a 4-byte size, then a
// 4-letter type.
//
// The size can't be more than the file, or it's 0 (to the end) or 1 (a 64-bit
// size follows). Text starts with printable bytes, which make a size of 512 MiB
// or more, so code named .mp4 fails this.
func isMP4(data []byte) bool {
	if len(data) < 8 || bytes.ContainsFunc(data[4:8], func(r rune) bool { return r < 0x20 || r >= 0x7f }) {
		return false
	}
	size := int64(binary.BigEndian.Uint32(data))
	return size <= 1 || size >= 8 && size <= int64(len(data))
}

const lfsPointer = "version https://git-lfs.github.com/spec/"

func checkContent(tree Tree) []Finding {
	var out []Finding
	refs, _ := tree.(*refTree)
	// Shady-link findings by message, merged at the end.
	var messages []string
	links := map[string][]Finding{}
	for _, e := range tree.entries().list {
		if !e.isFile() || isVendored(e.path) || slices.Contains(folders(e.path), ".git") {
			continue
		}
		if inCacheDir(e.path) || slices.Contains(lockfiles, basename(e.path)) {
			continue
		}
		var found []Finding
		var known bool
		if refs != nil {
			// Same file contents on another branch: reuse the result.
			found, known = refs.reader.contentMemo[refs.blobs[e.path]]
		}
		if !known {
			if data, ok := tree.read(e.path); ok {
				found = onePerLine(checkFile(e.path, data))
			}
			if refs != nil {
				refs.reader.contentMemo[refs.blobs[e.path]] = found
			}
		}
		for _, f := range found {
			f.Path = e.path
			if f.Rule != "content-shady-link" {
				out = append(out, f)
				continue
			}
			if links[f.Message] == nil {
				messages = append(messages, f.Message)
			}
			links[f.Message] = append(links[f.Message], f)
		}
	}
	for _, message := range messages {
		out = append(out, mergeLinks(links[message]))
	}
	return out
}

// mergeLinks makes one shady-link finding per domain, naming how many other
// files have it.
func mergeLinks(found []Finding) Finding {
	first := slices.MinFunc(found, func(a, b Finding) int { return cmp.Compare(a.Path, b.Path) })
	switch others := len(found) - 1; others {
	case 0:
	case 1:
		first.Message += "; 1 other file also links to it"
	default:
		first.Message += fmt.Sprintf("; %d other files also link to it", others)
	}
	return first
}

// onePerLine drops a warning on a line that already has a critical finding.
func onePerLine(found []Finding) []Finding {
	critical := map[int]bool{}
	for _, f := range found {
		if f.Severity == Critical && f.Line > 0 {
			critical[f.Line] = true
		}
	}
	return slices.DeleteFunc(found, func(f Finding) bool { return f.Severity != Critical && critical[f.Line] })
}

func checkFile(path string, data []byte) []Finding {
	var out []Finding
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if about := knownSample(digest); about != "" {
		out = append(out, newFinding(Critical, "ioc-file-hash", path, "matches a known sample: "+about).
			snippet("sha256 "+digest))
	}

	ext := extOf(path)
	if isTyped(ext) && len(data) > 0 && !realType(data, ext) {
		return append(out, fakeType(path, data, ext)...)
	}

	if slices.Contains(data[:min(len(data), 8192)], 0) {
		return out // binary
	}
	text := decode(data)
	kind := kindOf(path, text)
	if kind == "doc" {
		return out
	}

	out = append(out, indicators(path, text)...)
	if len(data) > maxPatternSize {
		return out
	}
	if minified.matches(path) || inDir(path, buildDirs) {
		return out // bundles and source maps legitimately use eval, atob and long lines
	}
	found := append(patterns(path, text, kind), readExec(path, text)...)
	if isFixtureData(path) {
		soften(found, nil, "the file is test fixture data")
	} else if isBundle(path, len(data), text) {
		soften(found, bundleRules, "the file is a minified bundle")
	}
	return append(out, found...)
}

// Test fixture data: saved pages, recorded HTTP responses and parser test data.
// Test runners load these files as data and don't run them. Code files in test
// folders keep full severity, because npm test and pytest run them.
var fixtureDirs = []string{"fixtures", "__fixtures__", "testdata", "test-pages", "vcr_cassettes", "cassettes"}
var fixtureExt = []string{".html", ".htm", ".json", ".yml", ".yaml", ".xml"}

// A large file with long lines is a minified bundle, where decode calls, eval
// and bidi characters in string data are normal. Padding a payload past this
// size only lowers these two rules. The other rules keep full severity.
const (
	bundleSize = 256 * 1024
	bundleLine = 500
)

var bundleRules = []string{"content-decode-exec", "content-bidi"}

func isFixtureData(path string) bool {
	return slices.Contains(fixtureExt, extOf(path)) && inDir(path, fixtureDirs)
}

func isBundle(path string, size int, text string) bool {
	parts := strings.Split(path, "/")
	if strings.Contains(basename(path), ".config.") ||
		slices.Contains(parts, ".vscode") || slices.Contains(parts, ".cursor") {
		return false // tools load these on their own
	}
	return size >= bundleSize && utf8.RuneCountInString(text) >= bundleLine*(strings.Count(text, "\n")+1)
}

// soften turns critical findings of the rules (all content rules if nil) into warnings.
func soften(found []Finding, rules []string, why string) {
	for i, f := range found {
		if f.Severity == Critical && (rules == nil || slices.Contains(rules, f.Rule)) {
			found[i].Severity = Warning
			found[i].Message += "; " + why
		}
	}
}

func extOf(path string) string {
	name := strings.ToLower(basename(path))
	if at := strings.LastIndexByte(name, '.'); at >= 0 {
		return name[at:]
	}
	return ""
}

func kindOf(path, text string) string {
	ext := extOf(path)
	switch {
	case slices.Contains(docExt, ext):
		return "doc"
	case slices.Contains(codeExt, ext) || strings.HasPrefix(text, "#!"):
		return "code"
	case buildFile.matches(path):
		return "build"
	}
	return "other"
}

// lineSpan is where the line holding pos starts and ends.
func lineSpan(text string, pos int) (int, int) {
	end := strings.IndexByte(text[pos:], '\n')
	if end < 0 {
		end = len(text)
	} else {
		end += pos
	}
	return strings.LastIndexByte(text[:pos], '\n') + 1, end
}

func lineAt(text string, pos int) string {
	start, end := lineSpan(text, pos)
	return text[start:end]
}

func lineNumber(text string, pos int) int { return strings.Count(text[:pos], "\n") + 1 }

func findingAt(severity Severity, rule, path, message, text string, pos int) Finding {
	return newFinding(severity, rule, path, message).at(lineNumber(text, pos)).snippet(lineAt(text, pos))
}

func indicators(path, text string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for m := range indicatorRe().all(text) {
		value := strings.ToLower(m.text)
		about := indicatorInfo()[value]
		if seen[value] || about == "" {
			continue
		}
		seen[value] = true
		out = append(out, findingAt(Critical, "ioc-indicator", path,
			"names known Contagious Interview infrastructure: "+about, text, m.start))
	}
	if m := staging.find(text); m != nil {
		out = append(out, findingAt(Critical, "ioc-staging-path", path,
			"URL has the numbered macOS/Linux/Windows payload path these campaigns use", text, m.start))
	}
	return out
}

func patterns(path, text, kind string) []Finding {
	out := slices.Concat(
		downloadExec(path, text),
		remoteEval(path, text),
		decodeExec(path, text),
		encodedPayload(path, text),
	)

	names := map[string]bool{}
	for m := range mangledRe.all(text) {
		names[m.text] = true
	}
	if len(names) >= 5 {
		m := mangledRe.find(text)
		out = append(out, findingAt(Critical, "content-js-obfuscation", path,
			fmt.Sprintf("has %d obfuscator-style names such as %s", len(names), m.text), text, m.start).
			snippet(m.text))
	}

	out = append(out, hiddenCode(path, text)...)

	if kind != "other" || strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".jsonc") {
		out = append(out, bidi(path, text)...)
	}
	out = append(out, powershell(path, text)...)

	m := reverseShell.find(text)
	if m == nil && pySocket.matches(text) {
		m = pyShell.find(text)
	}
	if m != nil {
		out = append(out, findingAt(Critical, "content-reverse-shell", path,
			"opens a shell for a remote machine", text, m.start))
	}

	if m := deadDrop.find(text); m != nil && jsExec.matches(text) {
		out = append(out, findingAt(Critical, "content-blockchain-dead-drop", path,
			"reads blockchain transactions and also uses eval or new Function", text, m.start))
	}

	for m := range shady.all(text) {
		// A link in a comment fetches nothing.
		if isComment(lineAt(text, m.start)) {
			continue
		}
		out = append(out, findingAt(Warning, "content-shady-link", path, "links to "+strings.ToLower(m.text)+
			", a service malware uses to fetch payloads or send data", text, m.start))
		break
	}
	for m := range ipURL.all(text) {
		address := parseIPv4(m.group(1))
		if isGlobal(address) && !slices.Contains(wellKnownIPs, address.String()) &&
			!indicatorRe().matches(m.text) {
			out = append(out, findingAt(Warning, "content-raw-ip-url", path,
				"has a URL with the public IP address "+address.String(), text, m.start))
			break
		}
	}
	return out
}

// Public DNS resolvers and common placeholder addresses. Nobody hosts a payload
// on a public resolver, and a DNS-over-HTTPS URL fetches no code.
var wellKnownIPs = []string{
	"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222",
	"208.67.220.220", "1.2.3.4", "93.184.216.34",
}

var notGlobal = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// parseIPv4 is not valid if text isn't an IPv4 address.
func parseIPv4(text string) netip.Addr {
	address, err := netip.ParseAddr(text)
	if err != nil || !address.Is4() {
		return netip.Addr{}
	}
	return address
}

// isGlobal is ipaddress.IPv4Address.is_global.
func isGlobal(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	if s := address.String(); s == "192.0.0.9" || s == "192.0.0.10" {
		return true
	}
	return !slices.ContainsFunc(notGlobal, func(p netip.Prefix) bool { return p.Contains(address) })
}

func isComment(line string) bool {
	return hasAnyPrefix(lstrip(line), "//", "#", "*", "/*", "<!--", "--")
}

func downloadExec(path, text string) []Finding {
	// HTML can't pipe anything into a shell; a page that shows an install
	// command is documentation. Workflows under .github/ and actions run on
	// CI runners, not on the machine of someone who clones, installs or opens
	// the project, so an attacker gains nothing there against that person.
	ext, name := extOf(path), basename(path)
	if ext == ".html" || ext == ".htm" || name == "action.yml" || name == "action.yaml" ||
		slices.Contains(folders(path), ".github") {
		return nil
	}
	const rule = "content-download-exec"
	const message = "pipes a download into a shell or interpreter, which runs whatever the server sends"
	warning := -1
	for m := range downloadExecRe.all(text) {
		line := lineAt(text, m.start)
		if isComment(line) {
			continue // a usage note at the top of an install script
		}
		if why := riskyURL(line, true); why != "" {
			return []Finding{findingAt(Critical, rule, path, message+"; the URL is "+why, text, m.start)}
		}
		if warning < 0 {
			warning = m.start
		}
	}
	if warning < 0 {
		return nil
	}
	return []Finding{findingAt(Warning, rule, path, message, text, warning)}
}

var urlRe = newRe(`\b(https?)://([^\s/'"`+"`"+`:)]+)`, "i")
var localHosts = []string{"localhost", "127.0.0.1", "0.0.0.0", "[::1]"}

// riskyURL is why a URL on this line is worth more than a warning, or "".
//
// With plainHTTP false, plain HTTP to a remote host doesn't count.
func riskyURL(line string, plainHTTP bool) string {
	if indicatorRe().matches(line) {
		return "a known indicator"
	}
	if staging.matches(line) {
		return "a campaign staging path"
	}
	if shady.matches(line) {
		return "a shady service"
	}
	for m := range urlRe.all(line) {
		address := parseIPv4(m.group(2))
		if isGlobal(address) {
			return "a raw public IP address"
		}
		local := address.IsValid() || slices.Contains(localHosts, strings.ToLower(m.group(2)))
		if plainHTTP && strings.EqualFold(m.group(1), "http") && !local {
			return "plain HTTP"
		}
	}
	return ""
}

// How far apart, in lines, a decode call and an exec call may be.
const (
	near = 5  // critical: the decoded text is run right away
	far  = 20 // warning: further apart, the two are usually unrelated
)

var (
	literalArg = matchRe(`\s*b?['"]([A-Za-z0-9+/]{8,}={0,2})['"]`, "")
	fetchCall  = newRe(`\b(axios(\.\w+)?|fetch|https?\.get|request)\s*\(`, "")
)

func hiddenCode(path, text string) []Finding {
	gap := strings.Repeat(" ", 50)
	var warning []Finding
	for m := range hiddenRe.all(text) {
		start, end := lineSpan(text, m.start)
		hidden := lstrip(text[start:end])
		if at := strings.Index(hidden, gap); at >= 0 {
			hidden = strip(hidden[at:])
		}
		number := lineNumber(text, m.start)
		report := func(severity Severity) []Finding {
			return []Finding{newFinding(severity, "content-hidden-code", path, fmt.Sprintf(
				"line %d has code after %d characters of whitespace, past the edge of most editors",
				number, utf8.RuneCountInString(m.text))).at(number).snippet(hidden)}
		}
		if suspicious(hidden) || jsExec.matches(hidden) || pyExec.matches(hidden) {
			return report(Critical)
		}
		if warning == nil && looksLikeCode(hidden) && !blockIndent(text[:start], m.text) {
			warning = report(Warning)
		}
	}
	return warning
}

// looksLikeCode reports whether text after a long gap could do something: not a
// comment, table or word.
func looksLikeCode(hidden string) bool {
	if hasAnyPrefix(hidden, "//", "#", "/*", "<!--") {
		return false // an aligned trailing comment
	}
	return codeWords.matches(hidden) || strings.ContainsAny(hidden, "(=")
}

// blockIndent reports whether a deeply indented line sits in a block indented
// about as deep. above is the text before the line.
func blockIndent(above, matched string) bool {
	if !startsWithSpace(matched) {
		return false // a gap inside the line, not an indent
	}
	for above != "" {
		above = strings.TrimSuffix(above, "\n")
		at := strings.LastIndexByte(above, '\n') + 1
		if line := above[at:]; strip(line) != "" {
			indent := utf8.RuneCountInString(line) - utf8.RuneCountInString(lstrip(line))
			diff := indent - utf8.RuneCountInString(matched)
			return diff >= -40 && diff <= 40
		}
		above = above[:at]
	}
	return false
}

func remoteEval(path, text string) []Finding {
	const rule = "content-remote-eval"
	warning := -1
	for m := range remoteEvalRe.all(text) {
		if m.group(4) == "body" {
			owner := m.group(3)
			owner = owner[strings.LastIndexByte(owner, '.')+1:]
			if owner == "document" {
				continue // the page's own DOM, not a response
			}
			if owner == "req" || owner == "request" {
				// Code sent in a request, as a dev server or a web shell runs it.
				if warning < 0 {
					warning = m.start
				}
				continue
			}
		}
		return []Finding{findingAt(Critical, rule, path, "runs code it fetched over the network", text, m.start)}
	}
	if warning < 0 {
		return nil
	}
	return []Finding{findingAt(Warning, rule, path,
		"runs code sent in an HTTP request, if someone starts this server", text, warning)}
}

// bidi is critical when a line leaves a bidi control open, a warning when all close.
func bidi(path, text string) []Finding {
	const rule = "content-bidi"
	first := -1
	has := func(pos int) string {
		r, _ := utf8.DecodeRuneInString(text[pos:])
		return fmt.Sprintf("has the bidirectional control character U+%04X", r)
	}
	for pos := 0; pos <= len(text); {
		m := bidiRe.find(text[pos:])
		if m == nil {
			break
		}
		at := pos + m.start
		start, end := lineSpan(text, at)
		if !bidiClosed(text[start:end]) {
			return []Finding{findingAt(Critical, rule, path, has(at)+
				", which makes code display differently from how it runs", text, at)}
		}
		if first < 0 {
			first = at
		}
		pos = end + 1
	}
	if first < 0 {
		return nil
	}
	return []Finding{findingAt(Warning, rule, path, has(first)+
		"; every one on the line is closed on the same line, as in test strings", text, first)}
}

// bidiClosed reports whether every embedding, override and isolate in one line
// is closed in it.
//
// PDF closes an embedding or override, and PDI closes an isolate and anything
// opened inside it. Trojan Source lines leave one open to the end of the line.
func bidiClosed(line string) bool {
	stack := ""
	for _, r := range line {
		switch r {
		case 0x202a, 0x202b, 0x202d, 0x202e: // LRE, RLE, LRO, RLO
			stack += "e"
		case 0x2066, 0x2067, 0x2068: // LRI, RLI, FSI
			stack += "i"
		case 0x202c: // PDF
			if !strings.HasSuffix(stack, "e") {
				return false
			}
			stack = stack[:len(stack)-1]
		case 0x2069: // PDI
			at := strings.LastIndexByte(stack, 'i')
			if at < 0 {
				return false
			}
			stack = stack[:at]
		}
	}
	return stack == ""
}

// chocolatey is the installer command from chocolatey.org. Someone who controls
// that site could serve a payload, so it stays a warning rather than a skip.
var chocolatey = fullRe(`https://(community\.)?chocolatey\.org/install\.ps1`, "i")
var anyURL = newRe(`https?://[^\s'"()]+`, "i")

func powershell(path, text string) []Finding {
	const rule = "content-powershell-cradle"
	warning := -1
	for m := range powershellRe.all(text) {
		urls, official := 0, true
		for u := range anyURL.all(lineAt(text, m.start)) {
			urls++
			official = official && chocolatey.matches(u.text)
		}
		encoded := m.groups[1] != nil
		if !encoded && urls > 0 && official {
			if warning < 0 {
				warning = m.start
			}
			continue
		}
		return []Finding{findingAt(Critical, rule, path,
			"runs an encoded or downloaded PowerShell command", text, m.start)}
	}
	if warning < 0 {
		return nil
	}
	return []Finding{findingAt(Warning, rule, path,
		"downloads and runs the official Chocolatey installer", text, warning)}
}

func decodeExec(path, text string) []Finding {
	starts := []int{0}
	for i := range len(text) {
		if text[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	fetches := fetchCall.matches(text)
	py := decodeExecOne(path, text, starts, fetches, pyDecode, pyExec)
	js := decodeExecOne(path, text, starts, fetches, jsDecode, jsExec)
	if py == nil || js != nil && js[0].Severity > py[0].Severity {
		return js
	}
	return py
}

// decodeExecOne is the finding for the decode call nearest to an exec call, if
// any is near.
func decodeExecOne(path, text string, starts []int, fetches bool, decode, execute *Re) []Finding {
	const rule = "content-decode-exec"
	lineOf := func(pos int) int { return sort.SearchInts(starts, pos+1) }
	var execs []int
	for m := range execute.all(text) {
		execs = append(execs, lineOf(m.start))
	}
	if execs == nil {
		return nil
	}
	var warning []Finding
	for d := range decode.all(text) {
		number := lineOf(d.start)
		i := sort.SearchInts(execs, number)
		gap := len(starts)
		for j := max(i-1, 0); j < min(i+1, len(execs)); j++ {
			gap = min(gap, max(execs[j]-number, number-execs[j]))
		}
		away := plural(gap, "line") + " away"
		message := ""
		switch {
		case gap == 0:
			message = "decodes base64 and runs it"
		case gap <= near:
			message = "decodes base64 and runs it " + away
		case fetches && decodesToURL(text, d.start):
			message = "decodes a hidden URL, fetches it and calls eval or exec"
		default:
			if gap <= far && warning == nil {
				warning = []Finding{findingAt(Warning, rule, path,
					"decodes base64 and calls eval or exec "+away, text, d.start)}
			}
			continue
		}
		return []Finding{findingAt(Critical, rule, path, message, text, d.start)}
	}
	return warning
}

// b64decode is base64.b64decode(blob + padding, validate=True).
func b64decode(blob string) ([]byte, bool) {
	blob += strings.Repeat("=", (4-len(blob)%4)%4)
	data, err := base64.StdEncoding.DecodeString(blob)
	return data, err == nil
}

// decodesToURL reports whether this decode call's argument is a base64 literal of a URL.
func decodesToURL(text string, decodeAt int) bool {
	_, args, _ := strings.Cut(text[decodeAt:], "(")
	m := literalArg.find(args)
	if m == nil {
		return false
	}
	plain, ok := b64decode(m.group(1))
	return ok && hasAnyPrefix(string(plain), "http://", "https://")
}

func encodedPayload(path, text string) []Finding {
	i := 0
	for m := range base64Blob.all(text) {
		if i++; i > 20 {
			break
		}
		if strings.Contains(tail(text[:m.start], 40, ""), "base64,") {
			continue // a data: URI, usually an image or a source map
		}
		if strings.Contains(tail(text[:m.start], 2000, urlStops), "://") {
			// Part of a URL, such as a playground link. Code that decodes and
			// runs it still needs a decode call, which content-decode-exec checks.
			continue
		}
		data, ok := b64decode(m.text)
		if !ok || !utf8.Valid(data) {
			continue
		}
		plain := string(data)
		if !mostlyPrintable(plain) || !isCode(plain) {
			continue
		}
		return []Finding{findingAt(Critical, "content-encoded-payload", path, fmt.Sprintf(
			"has a %d-character base64 string that decodes to code", len(m.text)), text, m.start).snippet(plain)}
	}
	return nil
}

func mostlyPrintable(plain string) bool {
	total, printable := 0, 0
	for _, r := range plain {
		total++
		if isPrintable(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return float64(printable) >= 0.95*float64(total)
}

const urlStops = " \t\r\n'\"`()<>"

// tail is the last characters of text, at most n and none of the stops.
func tail(text string, n int, stops string) string {
	at := len(text)
	for ; n > 0 && at > 0; n-- {
		r, size := utf8.DecodeLastRuneInString(text[:at])
		if strings.ContainsRune(stops, r) {
			break
		}
		at -= size
	}
	return text[at:]
}

// isCode reports whether decoded base64 text looks like code rather than data.
func isCode(plain string) bool {
	start := strings.ToLower(head(strings.TrimLeft(plain, "\ufeff \t\r\n"), 20))
	if hasAnyPrefix(start, "<!doctype", "<html", "<?xml") {
		// A saved page or an XML reply, as in recorded HTTP responses. A page
		// only runs in a browser, and code that decodes it to run it still
		// needs a decode call, which content-decode-exec checks.
		return false
	}
	words := 0
	for m := range codeWords.all(plain) {
		words++
		if !strings.HasPrefix(m.text, "http") {
			return true
		}
	}
	// JSON, XML and JWTs carry URLs all the time, and old pages still link over
	// plain HTTP. A URL alone counts only when it is a known indicator, a staging
	// path, a shady service or a raw public IP.
	return words > 0 && riskyURL(plain, false) != ""
}

// Image formats that browsers and image libraries open whatever the extension.
var imageExt = []string{".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp"}

// isImage reports whether the bytes start like a PNG, JPEG, GIF, ICO, BMP or WebP image.
func isImage(data []byte) bool {
	for _, ext := range []string{".png", ".jpg", ".gif", ".ico", ".webp"} {
		if realType(data, ext) {
			return true
		}
	}
	// "BM" alone could start a line of code, so also need the four reserved
	// header bytes, which are zero in real BMP files and can't be in source text.
	return len(data) >= 10 && string(data[:2]) == "BM" && string(data[6:10]) == "\x00\x00\x00\x00"
}

func fakeType(path string, data []byte, ext string) []Finding {
	if bytes.HasPrefix(data, []byte(lfsPointer)) {
		return nil // a Git LFS pointer, fetched later by git lfs
	}
	if slices.Contains(imageExt, ext) && isImage(data) {
		// A JPEG named .png or a PNG named .ico is a real image either way.
		// Fonts stay strict: a font loader doesn't accept another format.
		return nil
	}
	if len(data) < 64 && !textHasCode(decode(data)) {
		return nil // a placeholder such as "x" or "png", too small to hold a payload
	}
	data = data[:min(len(data), 4096)]
	line, text := 0, ""
	if !slices.Contains(data, 0) {
		line, text = 1, decode(data)
	}
	severity, why := Warning, ""
	if textHasCode(text) {
		severity, why = Critical, "; it's text that looks like code"
	} else if encoding := encodedCode(text); encoding != "" {
		severity, why = Critical, "; it's "+encoding+" text that decodes to code"
	}
	f := newFinding(severity, "fake-file-type", path, fmt.Sprintf(
		"is named %s but its bytes aren't a %s file%s", ext, ext[1:], why)).at(line)
	if strip(text) != "" {
		f = f.snippet(splitlines(text)[0])
	}
	return []Finding{f}
}

func textHasCode(text string) bool {
	return codeWords.matches(text) || mangledRe.matches(text) || suspicious(text)
}

var hexText = fullRe(`[0-9a-fA-F\s]+`, "")
var base64Text = fullRe(`[A-Za-z0-9+/_\-\s]+={0,2}\s*`, "")

// encodedCode is "hex" or "base64" if the text is only that encoding and
// decodes to code.
func encodedCode(text string) string {
	compact := strings.Map(func(r rune) rune {
		if isSpace(r) {
			return -1
		}
		return r
	}, text)
	if utf8.RuneCountInString(compact) < 32 {
		return ""
	}
	encoding := ""
	var decoded []byte
	switch {
	case hexText.matches(text):
		encoding = "hex"
		decoded, _ = hex.DecodeString(compact[:len(compact)/2*2])
	case base64Text.matches(text):
		encoding = "base64"
		body := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(compact, "="))
		var ok bool
		if decoded, ok = b64decode(body[:len(body)/4*4]); !ok {
			return ""
		}
	default:
		return ""
	}
	if plain := decode(decoded); !mostlyPrintable(plain) || !textHasCode(plain) {
		return ""
	}
	return encoding
}

var (
	readFile = newRe(`\breadFile(Sync)?\s*\(`, "")
	// The global eval, not a method such as page.eval in a browser test.
	runCode = newRe(`(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*runIn\w*\s*\(`, "")
	// A path that names a font, image, 3D model or media file. Nothing honest
	// reads one of these to run it as code.
	assetPath = newRe(`[\w./-]+\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|bmp|webp|svg|glb|gltf|obj|fbx|`+
		`mp3|mp4|wav|ogg|webm)(?=['"`+"`"+`])`, "i")
)

var jsExt = []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ""}

// readExec finds a JavaScript file that reads a file and runs code with eval,
// new Function or vm.
//
// Critical when a read names an asset. Otherwise a warning, and only when the
// code runs within 10 lines after a read, as in a loader. Test runners and build
// scripts that read a file and eval something far away stay quiet. Files with no
// extension count too, since `node file` runs them.
func readExec(path, text string) []Finding {
	if !slices.Contains(jsExt, extOf(path)) {
		return nil
	}
	runs := slices.Collect(runCode.all(text))
	if len(runs) == 0 {
		return nil
	}
	const rule = "content-read-exec"
	what := func(run *Match) string { return strip(strings.TrimRight(run.text, "(")) }
	var readLines []int
	for m := range readFile.all(text) {
		if asset := assetPath.find(callArgs(text[m.end:])); asset != nil {
			return []Finding{findingAt(Critical, rule, path, "reads "+asset.text+", a file named like an "+
				"asset, and runs code with "+what(runs[0]), text, runs[0].start)}
		}
		readLines = append(readLines, lineNumber(text, m.start))
	}
	for _, run := range runs {
		line := lineNumber(text, run.start)
		if slices.ContainsFunc(readLines, func(n int) bool { return line >= n && line <= n+10 }) {
			return []Finding{findingAt(Warning, rule, path, "reads a file and runs code with "+what(run)+
				" a few lines later", text, run.start)}
		}
	}
	return nil
}

// callArgs is the text of a call's arguments: from the start of text, just after
// the call's "(", to the matching ")".
func callArgs(text string) string {
	text = head(text, 500)
	depth := 1
	for i, r := range text {
		switch r {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return text[:i]
			}
		}
	}
	return text
}
