package dontrun

import (
	"path"
	"slices"
	"strings"
)

// Which install files a plain install of the project runs.
//
// npm install at a project root runs the root package.json, its workspace
// members and its file: and link: dependencies. pip install . runs the root
// setup.py or pyproject.toml. An install file anywhere else runs only when
// someone installs inside its folder, so checks report it as a warning.
//
// A project root is the tree root, a single folder that wraps the whole tree
// (zips often have one), or the folder of any .git inside the tree.
//
// A file under a folder with a common app name (backend, client and so on)
// counts as reached. Fake job assessments tell the candidate to run
// `cd backend && npm install`, so payloads sit in those folders.

var appDirs = []string{"backend", "frontend", "server", "client", "api", "web", "app"}

var localSpec = matchRe(`^(file|link):(.+)$`, "")

var reachDepFields = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

// reach holds the project roots of a tree and the package.json folders an
// install there runs.
type reach struct {
	roots []string
	npm   map[string]bool
}

func newReach(tree Tree) *reach {
	roots := projectRoots(tree)
	return &reach{roots, npmReach(tree, roots)}
}

// npmReaches is true when npm install at a project root reads this
// package.json or lockfile.
func (r *reach) npmReaches(path string) bool {
	return r.npm[parent(path)] || r.pipReaches(path)
}

// pipReaches is true when pip install . at a project root runs this file.
func (r *reach) pipReaches(path string) bool {
	folder := parent(path)
	return slices.Contains(r.roots, folder) || inAppDir(folder, r.roots)
}

// rootOf is the deepest project root that holds path.
func rootOf(roots []string, path string) string {
	deepest := ""
	for _, root := range roots {
		if strings.HasPrefix(path, root) && len(root) > len(deepest) {
			deepest = root
		}
	}
	return deepest
}

// projectRoots are the folders (as prefixes) where someone would run the
// project's install.
func projectRoots(tree Tree) []string {
	roots := map[string]bool{"": true}
	// The folder every entry sits in: a zip's wrapper folder, or the folder of
	// a nested repo when this is one of its branches.
	var common []string
	first := true
	for _, e := range tree.entries().list {
		if strings.HasPrefix(e.path, "__MACOSX/") {
			continue
		}
		parts := folders(e.path)
		if first {
			common, first = parts, false
			continue
		}
		same := 0
		for same < min(len(common), len(parts)) && common[same] == parts[same] {
			same++
		}
		common = common[:same]
	}
	if len(common) > 0 {
		roots[strings.Join(common, "/")+"/"] = true
	}
	for _, gitDir := range gitDirs(tree) {
		roots[workTree(gitDir)] = true
	}
	return sortedKeys(roots)
}

func inAppDir(folder string, roots []string) bool {
	return inDir(strings.ToLower(folder[len(rootOf(roots, folder)):]), appDirs)
}

// npmReach is the folders (as prefixes) whose package.json an install at a root runs.
func npmReach(tree Tree, roots []string) map[string]bool {
	packages := map[string]bool{}
	for _, e := range tree.entries().list {
		if basename(e.path) == "package.json" {
			packages[parent(e.path)] = true
		}
	}
	var todo []string
	for _, root := range roots {
		if packages[root] {
			todo = append(todo, root)
		}
		globs := workspaceGlobs(tree, root)
		for folder := range packages {
			rel, ok := strings.CutPrefix(folder, root)
			rel = strings.TrimRight(rel, "/")
			if ok && rel != "" && slices.ContainsFunc(globs, func(g *Re) bool { return g.matches(rel) }) {
				todo = append(todo, folder)
			}
		}
	}
	reached := map[string]bool{}
	for len(todo) > 0 {
		folder := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if reached[folder] {
			continue
		}
		reached[folder] = true
		for _, dep := range localDeps(tree, folder) {
			if packages[dep] {
				todo = append(todo, dep)
			}
		}
	}
	return reached
}

func workspaceGlobs(tree Tree, root string) []*Re {
	workspaces := readPackage(tree, root+"package.json").get("workspaces")
	listed := asList(workspaces)
	if len(listed) == 0 {
		listed = asList(asDict(workspaces).get("packages"))
	}
	var patterns []string
	for _, item := range listed {
		patterns = append(patterns, asStr(item))
	}
	text, _ := readText(tree, root+"pnpm-workspace.yaml")
	patterns = append(patterns, pnpmPackages(text)...)
	var out []*Re
	for _, p := range patterns {
		if p = strip(p); p != "" && p[0] != '!' {
			out = append(out, glob(p))
		}
	}
	return out
}

// pnpmPackages is the packages: list of a pnpm-workspace.yaml, read without a
// YAML parser.
func pnpmPackages(text string) []string {
	var out []string
	inside := false
	for _, line := range splitlines(text) {
		item := strip(line)
		if item == "" || item[0] == '#' {
			continue
		}
		if !startsWithSpace(line) {
			key, rest, _ := strings.Cut(line, ":")
			inside = strip(key) == "packages"
			if inside && strings.HasPrefix(strip(rest), "[") {
				for v := range strings.SplitSeq(strings.Trim(rest, " []"), ",") {
					out = append(out, stripQuotes(strip(v)))
				}
				inside = false
			}
			continue
		}
		if inside && item[0] == '-' {
			out = append(out, stripQuotes(strip(before(item[1:], " #"))))
		}
	}
	return out
}

var globCache = map[string]*Re{}

// glob is a workspace glob as a regex on folder paths. Unknown syntax matches
// more, not less.
func glob(pattern string) *Re {
	if found := globCache[pattern]; found != nil {
		return found
	}
	rest := strings.TrimRight(strings.TrimPrefix(pattern, "./"), "/")
	var out strings.Builder
	for rest != "" {
		c := rest[0]
		switch {
		case strings.HasPrefix(rest, "**"):
			out.WriteString(".*")
			rest = rest[2:]
			continue
		case c == '*':
			out.WriteString("[^/]*")
		case c == '?':
			out.WriteString("[^/]")
		case c == '{', c == '[':
			out.WriteString(".*") // braces and classes: match anything here
			_, rest, _ = strings.Cut(rest, map[byte]string{'{': "}", '[': "]"}[c])
			continue
		default:
			size := len(head(rest, 1))
			out.WriteString(quoteMeta(rest[:size]))
			rest = rest[size:]
			continue
		}
		rest = rest[1:]
	}
	compiled := fullRe(out.String(), "")
	globCache[pattern] = compiled
	return compiled
}

func localDeps(tree Tree, folder string) []string {
	pkg := readPackage(tree, folder+"package.json")
	var out []string
	for _, field := range reachDepFields {
		for _, spec := range asDict(pkg.get(field)).all {
			m := localSpec.find(asStr(spec))
			if m == nil {
				continue
			}
			target := strip(m.group(2))
			if !strings.HasPrefix(target, "/") {
				target = folder + target
			}
			target = path.Clean(target)
			if target == "." {
				out = append(out, "")
			} else if !strings.HasPrefix(target, "..") {
				out = append(out, target+"/")
			}
		}
	}
	return out
}

func readPackage(tree Tree, path string) *Object {
	text, ok := readText(tree, path)
	if !ok {
		return emptyObject
	}
	doc, _ := parseJSON(text)
	return asDict(doc)
}
