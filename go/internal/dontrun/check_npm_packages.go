package dontrun

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	data "github.com/wubeZ/dontrun"
)

// npm dependencies that the GitHub Advisory Database lists as malware.
//
// The list is src/dontrun/data/malicious_npm.tsv, embedded in the binary. See
// src/dontrun/checks/npm_packages.py for which names and versions count.

var publicRegistries = []string{"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"}

// Specs and resolutions that point into the project or the disk, not a registry.
var (
	localProtocol   = matchRe(`^(file|link|workspace|portal):`, "")
	localDescriptor = newRe(`@(file|link|workspace|portal):`, "")
)

var (
	versionRe   = fullRe(`v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?`, "")
	comparator  = fullRe(`(<=|>=|<|>|=)?\s*(\S+)`, "")
	rcScope     = fullRe(`\s*["']?@([^:\s"']+):registry["']?\s*(?:=|\s)\s*(\S.*?)\s*`, "")
	yarnField   = fullRe(`\s+(version|resolved|resolution):?\s+"?([^"\s]+)"?\s*`, "")
	pnpmKey     = fullRe(`\s{2}['"]?(/?[^'"\s:]+)['"]?:\s*`, "")
	pnpmTarball = newRe(`\btarball:\s*['"]?([^'",}\s]+)`, "")
)

// advisory is what the bundled list says about one package name.
type advisory struct {
	// ranges is nil when every version is malicious.
	ranges []string
	ids    []string
}

// covers reports whether version is malicious. An unknown version counts only
// if all are.
func (a *advisory) covers(version string) bool {
	if a.ranges == nil {
		return true
	}
	key, ok := parseVersion(version)
	return ok && slices.ContainsFunc(a.ranges, func(r string) bool { return inRange(key, r) })
}

// advisories is the bundled list: one tab-separated line per package, # for comments.
var advisories = sync.OnceValue(func() map[string]*advisory {
	list := data.MaliciousNpm
	if path := testHook("DONTRUN_TEST_ADVISORIES"); path != "" {
		list = string(must(os.ReadFile(path)))
	}
	out := map[string]*advisory{}
	for line := range strings.SplitSeq(list, "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, "\t") // name, ids, published, versions
		a := &advisory{}
		for id := range strings.SplitSeq(fields[1], ",") {
			a.ids = append(a.ids, "GHSA-"+id)
		}
		if fields[3] != "*" {
			a.ranges = strings.Split(fields[3], "|")
		}
		out[fields[0]] = a
	}
	return out
})

// version orders versions the way semver does.
type version struct {
	numbers [3]string
	pre     []string
}

func parseVersion(text string) (version, bool) {
	m := versionRe.find(strip(text))
	if m == nil {
		return version{}, false
	}
	v := version{numbers: [3]string{m.group(1), m.group(2), m.group(3)}}
	if m.groups[4] != nil {
		v.pre = strings.Split(m.group(4), ".")
	}
	return v, true
}

func (v version) compare(w version) int {
	for i := range v.numbers {
		if c := compareNumbers(v.numbers[i], w.numbers[i]); c != 0 {
			return c
		}
	}
	// A release sorts after every prerelease of the same version.
	if v.pre == nil || w.pre == nil {
		return cmp.Compare(min(len(w.pre), 1), min(len(v.pre), 1))
	}
	return slices.CompareFunc(v.pre, w.pre, func(a, b string) int {
		isA, isB := isNumber(a), isNumber(b)
		switch {
		case isA && isB:
			return compareNumbers(a, b)
		case isA:
			return -1
		case isB:
			return 1
		}
		return cmp.Compare(a, b)
	})
}

func isNumber(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

// compareNumbers compares numbers of any size: the length first, then the digits.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
}

// inRange reports whether a version is in an advisory range such as
// ">= 1.0.0, < 1.0.5".
//
// A range dontrun can't read matches nothing, so a bad entry can't cause false
// alarms.
func inRange(key version, spec string) bool {
	any := false
	for part := range strings.SplitSeq(spec, ",") {
		if part = strip(part); part == "" {
			continue
		}
		any = true
		m := comparator.find(part)
		if m == nil {
			return false
		}
		bound, ok := parseVersion(m.group(2))
		if !ok {
			return false
		}
		c := key.compare(bound)
		switch m.group(1) {
		case "<":
			ok = c < 0
		case "<=":
			ok = c <= 0
		case ">":
			ok = c > 0
		case ">=":
			ok = c >= 0
		default:
			ok = c == 0
		}
		if !ok {
			return false
		}
	}
	return any
}

// dep is a dependency as one file names it.
type dep struct {
	name string
	// version is "" when the file doesn't pin one.
	version string
	line    int
	// resolved is where a lockfile says it was downloaded from.
	resolved string
}

func checkNpmPackages(tree Tree) []Finding {
	reach := newReach(tree)
	type manifest struct {
		path, text string
		deps       []dep
	}
	var manifests []manifest
	// Folder prefix -> scopes and scoped names that come from another registry.
	private := map[string][]string{}
	for _, e := range tree.entries().list {
		if isVendored(e.path) || inCacheDir(e.path) {
			continue
		}
		folder := parent(e.path)
		var scopes func(string) []string
		var parse func(string) []dep
		switch basename(e.path) {
		case ".npmrc", ".yarnrc":
			scopes = rcScopes
		case ".yarnrc.yml":
			scopes = yarnrcScopes
		case "package.json":
			parse = packageDeps
		case "package-lock.json", "npm-shrinkwrap.json":
			parse = npmLock
		case "yarn.lock":
			parse = yarnLock
		case "pnpm-lock.yaml":
			parse = pnpmLock
		default:
			continue
		}
		text, ok := readText(tree, e.path)
		if !ok {
			continue
		}
		if scopes != nil {
			for _, scope := range scopes(text) {
				private[folder] = append(private[folder], "@"+scope+"/")
			}
			continue
		}
		deps := parse(text)
		for _, d := range deps {
			if strings.HasPrefix(d.name, "@") && isPrivateHost(d.resolved) {
				private[folder] = append(private[folder], d.name)
			}
		}
		manifests = append(manifests, manifest{e.path, text, deps})
	}
	var out []Finding
	for _, m := range manifests {
		reached := reach.npmReaches(m.path)
		// What config and lockfiles in this folder and its parents mark as private.
		skip := map[string]bool{}
		for folder, names := range private {
			if strings.HasPrefix(parent(m.path), folder) {
				for _, name := range names {
					skip[name] = true
				}
			}
		}
		seen := map[[2]string]bool{}
		for _, d := range m.deps {
			a := advisories()[d.name]
			key := [2]string{d.name, d.version}
			if a == nil || seen[key] || !a.covers(d.version) || fromPrivateRegistry(d.name, skip) {
				continue
			}
			seen[key] = true
			out = append(out, advisoryFinding(m.path, m.text, d, a, reached))
		}
	}
	return out
}

// fromPrivateRegistry reports whether a scoped package comes from a registry
// other than the public one.
func fromPrivateRegistry(name string, private map[string]bool) bool {
	scope, _, ok := strings.Cut(name, "/")
	return ok && name[0] == '@' && (private[name] || private[scope+"/"])
}

// isPrivateHost reports whether link names a host other than the public npm registry.
func isPrivateHost(link string) bool {
	host := hostOf(stripQuotes(strip(link)))
	return host != "" && !slices.Contains(publicRegistries, host)
}

// hostOf is Python's urlsplit(link).hostname. url.Parse refuses hosts such as
// ${REGISTRY}, which Python doesn't.
func hostOf(link string) string {
	link = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(link)
	if scheme, rest, ok := strings.Cut(link, ":"); ok && scheme != "" && isName([]byte(scheme), "+-.") {
		link = rest
	}
	link, ok := strings.CutPrefix(link, "//")
	if !ok {
		return ""
	}
	if end := strings.IndexAny(link, "/?#"); end >= 0 {
		link = link[:end]
	}
	host := link[strings.LastIndexByte(link, '@')+1:]
	if strings.Contains(link, "[") != strings.Contains(link, "]") {
		return ""
	}
	if _, bracketed, ok := strings.Cut(host, "["); ok {
		return strings.ToLower(before(bracketed, "]"))
	}
	return strings.ToLower(before(host, ":"))
}

// rcScopes are the scopes that a .npmrc (@s:registry=url) or a .yarnrc
// ("@s:registry" url) maps to another registry.
func rcScopes(text string) []string {
	var out []string
	for _, line := range splitlines(text) {
		if m := rcScope.find(line); m != nil && isPrivateHost(m.group(2)) {
			out = append(out, strings.ToLower(m.group(1)))
		}
	}
	return out
}

// yarnrcScopes are the scopes whose npmScopes.<scope>.npmRegistryServer in
// .yarnrc.yml is another host.
func yarnrcScopes(text string) []string {
	var out []string
	inScopes := false
	scopeIndent, scope := -1, ""
	for _, line := range splitlines(text) {
		body := lstrip(line)
		if body == "" || body[0] == '#' {
			continue
		}
		key, value, _ := strings.Cut(strip(line), ":")
		key = stripQuotes(key)
		indent := len([]rune(line)) - len([]rune(body))
		switch {
		case indent == 0:
			inScopes = key == "npmScopes"
			scopeIndent = -1
		case !inScopes:
		case scopeIndent < 0 || indent <= scopeIndent:
			scopeIndent = indent
			scope = strings.ToLower(strings.TrimPrefix(key, "@"))
		case key == "npmRegistryServer" && isPrivateHost(value):
			out = append(out, scope)
		}
	}
	return out
}

func advisoryFinding(path, text string, d dep, a *advisory, reached bool) Finding {
	which := d.name + "@" + d.version
	if a.ranges == nil {
		which = "every version of " + d.name
	}
	message := fmt.Sprintf("GitHub advisory %s lists %s as npm malware. Installing or importing it runs "+
		"the attacker's code.", strings.Join(a.ids[:min(len(a.ids), 3)], ", "), which)
	severity := Critical
	if !reached {
		severity = Warning
		message += " It runs when someone installs inside " + parent(path) + ", which an install at the " +
			"project root doesn't reach."
	}
	f := newFinding(severity, "known-malicious-package", path, message).at(d.line)
	if d.line > 0 {
		if line := splitlines(text)[d.line-1]; line != "" {
			f = f.snippet(line)
		}
	}
	return f
}

// realName follows an npm alias such as "x": "npm:evil@1.0.0" to the package it
// installs.
func realName(name, spec string) (string, string) {
	target, ok := strings.CutPrefix(spec, "npm:")
	if !ok {
		return name, spec
	}
	name, version, _ := splitAtVersion(target)
	return name, version
}

// splitAtVersion splits at the first @ after the first character, which can
// start a scope.
func splitAtVersion(text string) (name, version string, ok bool) {
	first := len(head(text, 1))
	name, version, ok = strings.Cut(text[first:], "@")
	return text[:first] + name, version, ok
}

// localResolved reports whether a lockfile's resolved points at a path rather
// than a download.
func localResolved(resolved string) bool {
	value := stripQuotes(strip(resolved))
	return localProtocol.matches(value) || hasAnyPrefix(value, "./", "../", "/")
}

func exactVersion(spec string) string {
	spec = strip(strings.TrimPrefix(strip(spec), "="))
	if versionRe.matches(spec) {
		return spec
	}
	return ""
}

func packageDeps(text string) []dep {
	doc, _ := parseJSON(text)
	pkg := asDict(doc)
	if pkg.has("unity") {
		return nil // a Unity package manifest: Unity's registry, never npm
	}
	var out []dep
	for _, field := range reachDepFields {
		for key, value := range asDict(pkg.get(field)).all {
			spec, ok := value.(string)
			if !ok || localProtocol.matches(strip(spec)) {
				continue
			}
			name, spec := realName(key, spec)
			out = append(out, dep{name: name, version: exactVersion(spec), line: findLine(text, `"`+key+`"`)})
		}
	}
	return out
}

func npmLock(text string) []dep {
	doc, _ := parseJSON(text)
	lock := asDict(doc)
	var out []dep
	// lockfileVersion 2 and 3: a flat map of install paths.
	for key, value := range asDict(lock.get("packages")).all {
		entry := asDict(value)
		at := strings.LastIndex(key, "node_modules/")
		resolved, version := asStr(entry.get("resolved")), asStr(entry.get("version"))
		if at < 0 || entry.get("link") == true || localResolved(resolved) || localProtocol.matches(version) {
			continue
		}
		name := asStr(entry.get("name"))
		if name == "" {
			name = key[at+len("node_modules/"):]
		}
		out = append(out, dep{name, version, findLine(text, `"`+key+`"`), resolved})
	}
	// lockfileVersion 1: nested dependencies.
	return npmLockV1(text, asDict(lock.get("dependencies")), 0, out)
}

func npmLockV1(text string, deps *Object, depth int, out []dep) []dep {
	if depth > 50 {
		return out
	}
	for name, value := range deps.all {
		entry := asDict(value)
		version, resolved := asStr(entry.get("version")), asStr(entry.get("resolved"))
		if !localProtocol.matches(version) && !localResolved(resolved) {
			real, version := realName(name, version)
			line := orLine(
				func() int { return findLine(text, `"`+name+`": {`) },
				func() int { return findLine(text, `"`+name+`"`) },
			)
			out = append(out, dep{real, version, line, resolved})
		}
		out = npmLockV1(text, asDict(entry.get("dependencies")), depth+1, out)
	}
	return out
}

// descriptorName is the package in a yarn.lock descriptor: x@^1, @s/x@npm:^1,
// a@npm:evil@1.
func descriptorName(descriptor string) string {
	name, rest, _ := splitAtVersion(stripQuotes(strip(descriptor)))
	if alias, ok := strings.CutPrefix(rest, "npm:"); ok {
		if real, _, ok := splitAtVersion(alias); ok {
			return real
		}
	}
	return name
}

func yarnLock(text string) []dep {
	type block struct {
		names  []string
		line   int
		fields map[string]string
	}
	var blocks []*block
	for i, line := range splitlines(text) {
		if body := lstrip(line); body == "" || body[0] == '#' {
			continue
		}
		if !startsWithSpace(line) {
			b := &block{line: i + 1, fields: map[string]string{}}
			for descriptor := range strings.SplitSeq(strings.TrimRight(rstrip(line), ":"), ",") {
				// A local descriptor (x@file:../x, x@workspace:.) isn't from a registry.
				name := descriptorName(descriptor)
				if !localDescriptor.matches(descriptor) && !slices.Contains(b.names, name) {
					b.names = append(b.names, name)
				}
			}
			blocks = append(blocks, b)
			continue
		}
		if m := yarnField.find(line); m != nil && len(blocks) > 0 {
			fields := blocks[len(blocks)-1].fields
			if _, ok := fields[m.group(1)]; !ok {
				fields[m.group(1)] = m.group(2)
			}
		}
	}
	var out []dep
	for _, b := range blocks {
		version, resolved := b.fields["version"], b.fields["resolved"]
		if version == "" || localDescriptor.matches(b.fields["resolution"]) || localResolved(resolved) {
			continue
		}
		for _, name := range b.names {
			out = append(out, dep{name, version, b.line, resolved})
		}
	}
	return out
}

func pnpmLock(text string) []dep {
	var out []dep
	section := ""
	// Whether the last entry of out is the package being read.
	open := false
	for i, line := range splitlines(text) {
		if line != "" && !startsWithSpace(line) {
			section = strip(before(line, ":"))
			open = false
			continue
		}
		if section != "packages" && section != "snapshots" {
			continue
		}
		if m := pnpmKey.find(line); m != nil {
			name, version, ok := pnpmPackage(m.group(1))
			if ok {
				out = append(out, dep{name: name, version: version, line: i + 1})
			}
			open = ok
			continue
		}
		// A package from another registry has its tarball URL in resolution.
		if m := pnpmTarball.find(line); m != nil && open && out[len(out)-1].resolved == "" {
			out[len(out)-1].resolved = m.group(1)
		}
	}
	return out
}

// pnpmPackage splits a pnpm package key: /x/1.0.0 (v5), /x@1.0.0 (v6) or
// x@1.0.0(peer) (v9).
func pnpmPackage(key string) (name, version string, ok bool) {
	key = before(strings.TrimPrefix(key, "/"), "(")
	if name, version, ok = splitAtVersion(key); !ok {
		at := strings.LastIndexByte(key, '/')
		if at < 0 {
			return "", "", false
		}
		name, version = key[:at], key[at+1:]
	}
	version = before(version, "_")
	return name, version, name != "" && versionRe.matches(version)
}
