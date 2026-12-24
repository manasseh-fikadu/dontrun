package dontrun

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// npm, yarn, pnpm and bun files that run code on install.

// Scripts npm, yarn, pnpm and bun run on a plain npm install. The install trio
// is the classic attack. prepare and friends usually just build the package, so
// they're critical only when the script looks suspicious.
var installScripts = []string{"preinstall", "install", "postinstall"}
var buildScripts = []string{"preprepare", "prepare", "postprepare", "prepublish", "dependencies"}

var runScript = newRe(`\b(?:npm|pnpm|yarn|bun)(?:\s+run)?\s+([\w:.-]+)`, "")

// Install scripts that only call well-known tools. Still code from
// node_modules, so still reported, but as a warning.
var commonInstall = fullRe(
	`(npx )?(husky( install)?|lefthook install|simple-git-hooks|patch-package|`+
		`node-gyp rebuild|tsc( -b| --build)?|ngcc|prisma generate|nuxt prepare|nuxi prepare|`+
		`svelte-kit sync|astro sync|playwright install|electron-builder install-app-deps|`+
		`(npm|pnpm|yarn) run build)`, "")

var npmDepFields = []string{
	"dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
	"bundleDependencies", "overrides", "resolutions",
}

var (
	remoteSpec      = matchRe(`^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?://)`, "")
	githubShorthand = matchRe(`^[\w.-]+/[\w.-]+(#.*)?$`, "")
	fallback        = newRe(`\s*\|\|\s*(true|echo\s*(''|"")?|exit 0)\s*$`, "")
	yarnRelease     = newRe(`\.yarn/releases/yarn-[\d.]+(-[\w.]+)?\.c?js`, "")
)

// .npmrc keys npm treats as programs or loader options.
var npmrcExec = map[string]string{
	"script-shell":  "runs every npm script through this program",
	"node-options":  "passes these options to every node process npm starts",
	"onload-script": "loads this script every time npm starts (older npm)",
	"git":           "uses this program as git when installing git dependencies",
	"shell":         "uses this program for npm exec and npm explore",
	"editor":        "uses this program for npm edit and npm config edit",
}

func checkJavaScript(tree Tree) []Finding {
	var out []Finding
	reach := newReach(tree)
	// node_modules roots per project root, reported once each below.
	var projects []string
	shipped := map[string][]string{}
	for _, e := range tree.entries().list {
		parts := folders(e.path)
		if i := slices.Index(parts, "node_modules"); i >= 0 {
			folder := strings.Join(parts[:i+1], "/")
			project := rootOf(reach.roots, folder)
			if shipped[project] == nil {
				projects = append(projects, project)
			}
			if !slices.Contains(shipped[project], folder) {
				shipped[project] = append(shipped[project], folder)
			}
			continue
		}
		name := basename(e.path)
		if name == ".pnpmfile.cjs" || name == ".pnpmfile.mjs" || name == "pnpmfile.js" {
			out = append(out, newFinding(Critical, "pnpmfile", e.path,
				"pnpm loads this file and runs its hooks on every pnpm install"))
			continue
		}
		var check func(path, text string) []Finding
		switch name {
		case "package.json":
			check = func(path, text string) []Finding { return packageJSON(tree, path, text, reach) }
		case ".npmrc":
			check = npmrc
		case ".yarnrc.yml", ".yarnrc":
			check = yarnrc
		case "pnpm-workspace.yaml":
			check = pnpmWorkspace
		default:
			continue
		}
		if text, ok := readText(tree, e.path); ok {
			out = append(out, check(e.path, text)...)
		}
	}
	for _, project := range projects {
		out = append(out, nodeModulesFinding(shipped[project]))
	}
	return out
}

// nodeModulesFinding is one finding per project. Test fixtures can hold
// hundreds of these folders.
//
// Folders under test paths are counted too: dontrun never scans inside
// node_modules, so this finding is the only sign that unscanned code is there.
func nodeModulesFinding(shipped []string) Finding {
	slices.SortFunc(shipped, func(a, b string) int {
		return cmp.Or(strings.Count(a, "/")-strings.Count(b, "/"), cmp.Compare(a, b))
	})
	ships, folder := "the project ships installed packages", "folder"
	if len(shipped) > 1 {
		ships += fmt.Sprintf(" in %d node_modules folders, this one first", len(shipped))
		folder = "folders"
	}
	return newFinding(Warning, "node-modules-shipped", shipped[0], ships+". dontrun doesn't scan "+
		"them, and npm start or npm test would run them as-is. Delete the "+folder+" and install fresh.")
}

func packageJSON(tree Tree, path, text string, reach *reach) []Finding {
	var out []Finding
	doc, ok := parseJSON(text)
	if !ok {
		return nil // npm refuses to install from a broken package.json
	}
	pkg := asDict(doc)

	reached := reach.npmReaches(path)
	// A package.json in a test folder that no install reaches only drops its
	// warnings. Anything that would be critical at the root is still shown.
	quiet := !reached && isTestPath(path[len(rootOf(reach.roots, path)):])
	outside := ""
	if !reached {
		outside = " inside " + strings.TrimRight(parent(path), "/") + "/. An install at the project root " +
			"doesn't run it, because the folder isn't the root, a workspace or a file: dependency"
	}

	scripts := map[string]string{}
	for key, value := range asDict(pkg.get("scripts")).all {
		if script, ok := value.(string); ok {
			scripts[key] = script
		}
	}
	for i, name := range slices.Concat(installScripts, buildScripts) {
		script := strip(scripts[name])
		if script == "" {
			continue
		}
		expanded := expandScript(scripts, script, 0)
		severity := Warning
		isInstall := i < len(installScripts)
		if suspicious(expanded) ||
			isInstall && !commonInstall.matches(fallback.replaceAll(script, "")) {
			severity = Critical
		}
		if severity == Warning && quiet {
			continue
		}
		if !reached {
			severity = Warning
		}
		snippet := script
		if expanded != script {
			snippet += "  [calls: " + expanded[len(script)+3:] + "]"
		}
		out = append(out, newFinding(severity, "npm-install-script", path,
			"npm runs the "+repr(name)+" script on npm install"+outside).
			at(findLine(text, `"`+name+`"`)).snippet(snippet))
	}

	_, hasInstall := scripts["install"]
	_, hasPreinstall := scripts["preinstall"]
	if tree.entries().has(parent(path)+"binding.gyp") && !hasInstall && !hasPreinstall && !quiet {
		out = append(out, newFinding(Warning, "npm-install-script", path,
			"binding.gyp is present, so npm install runs node-gyp rebuild and compiles it"+outside))
	}

	if quiet {
		return out
	}
	for _, field := range npmDepFields {
		for dep, value := range asDict(pkg.get(field)).all {
			spec := asStr(value)
			if remoteSpec.matches(spec) || githubShorthand.matches(spec) {
				out = append(out, newFinding(Warning, "npm-remote-dependency", path, dep+" comes from a "+
					"git repo or URL instead of the registry; npm runs its install scripts, and prepare for "+
					"git repos").at(findLine(text, `"`+dep+`"`)).snippet(dep+": "+spec))
			}
		}
	}
	return out
}

// expandScript follows `npm run x` into script x, so a harmless-looking alias
// can't hide a payload.
func expandScript(scripts map[string]string, script string, depth int) string {
	if depth > 5 {
		return script
	}
	out := script
	for m := range runScript.all(script) {
		called := m.group(1)
		if inner, ok := scripts[called]; ok && called != script {
			out += " ; " + expandScript(scripts, inner, depth+1)
		}
	}
	return out
}

func npmrc(path, text string) []Finding {
	var out []Finding
	for i, line := range splitlines(text) {
		line = strip(line)
		key, value, ok := strings.Cut(line, "=")
		if !ok || hasAnyPrefix(line, "#", ";") {
			continue
		}
		key, value = strings.ToLower(strip(key)), strip(value)
		isPublic := strings.Contains(value, "registry.npmjs.org") || strings.Contains(value, "registry.yarnpkg.com")
		if why := npmrcExec[key]; why != "" {
			out = append(out, newFinding(Critical, "npmrc-exec", path, "npm "+why).at(i+1).snippet(line))
		} else if reenablesScripts(key, value) {
			out = append(out, scriptsFinding(path, i+1, line))
		} else if (key == "registry" || strings.HasSuffix(key, ":registry")) && !isPublic {
			out = append(out, newFinding(Warning, "npmrc-registry", path,
				"installs packages from a registry other than npmjs.org").at(i+1).snippet(line))
		}
	}
	return out
}

func yarnrc(path, text string) []Finding {
	var out []Finding
	isSplit := func(r rune) bool { return r == ':' || isSpace(r) }
	for i, line := range splitlines(text) {
		line = strip(line)
		key, value := line, line
		if at := strings.IndexFunc(line, isSplit); at >= 0 {
			key, value = line[:at], strings.TrimLeftFunc(line[at:], isSplit)
		}
		switch key {
		case "yarnPath", "yarn-path":
			// Yarn 2+ projects commit .yarn/releases/yarn-x.y.z.cjs on purpose.
			severity := Critical
			if yarnRelease.matches(line) && !suspicious(line) {
				severity = Warning
			}
			out = append(out, newFinding(severity, "yarn-path", path,
				"every yarn command runs this JavaScript file instead of yarn itself").at(i+1).snippet(line))
		case "enableScripts", "ignore-scripts":
			if reenablesScripts(key, value) {
				out = append(out, scriptsFinding(path, i+1, line))
			}
		case "plugins", "injectEnvironmentFiles":
			out = append(out, newFinding(Warning, "yarn-plugin", path,
				"yarn loads plugins and files listed here on every command").at(i+1).snippet(line))
		}
	}
	return out
}

// Settings a project can use to turn install scripts back on after the user
// turned them off in their own config. A project's file wins over the user's.
var scriptSettings = map[string]string{
	"ignore-scripts":               "false", // npm, and Yarn 1's .yarnrc
	"enablescripts":                "true",  // Yarn 2+
	"dangerously-allow-all-builds": "true",  // pnpm 10, in .npmrc
	"dangerouslyallowallbuilds":    "true",  // pnpm 10, in pnpm-workspace.yaml
}

func reenablesScripts(key, value string) bool {
	expected, ok := scriptSettings[strings.ToLower(key)]
	return ok && strings.ToLower(stripQuotes(strip(value))) == expected
}

func scriptsFinding(path string, number int, line string) Finding {
	return newFinding(Warning, "install-scripts-enabled", path, "turns install scripts back on for "+
		"this project, even if you turned them off in your own config").at(number).snippet(line)
}

func pnpmWorkspace(path, text string) []Finding {
	var out []Finding
	for i, line := range splitlines(text) {
		line = strip(line)
		key, value, _ := strings.Cut(line, ":")
		if reenablesScripts(strip(key), value) {
			out = append(out, scriptsFinding(path, i+1, line))
		}
	}
	return out
}
