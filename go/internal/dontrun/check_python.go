package dontrun

import (
	"slices"
	"strings"
)

// Python files and settings that run code on install, test or interpreter start.

var knownBackends = []string{
	"setuptools.build_meta", "setuptools.build_meta:__legacy__", "hatchling.build",
	"poetry.core.masonry.api", "poetry.masonry.api", "flit_core.buildapi", "flit.buildapi",
	"pdm.backend", "pdm.pep517.api", "maturin", "scikit_build_core.build", "mesonpy",
	"uv_build", "sipbuild.api", "whey", "enscons.api", "pbr.build",
}

var pypiHosts = []string{"pypi.org", "files.pythonhosted.org", "pypi.python.org"}

var (
	requirementsFile = fullRe(`(.*requirements.*|constraints.*)\.(txt|in)|requirements/.+\.(txt|in)`, "")
	indexOption      = matchRe(`^(-i|--index-url|--extra-index-url|-f|--find-links)[\s=]+(\S+)`, "")
	sourceReq        = newRe(`^(-e\s|--editable\s|git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)|\s@\s`, "")
)

// Rules for code that pip runs when it builds a project. Outside a project
// root they run only when someone installs inside that folder.
var buildRules = []string{
	"setup-py", "pyproject-local-backend", "hatch-build-hook", "poetry-build-script", "pdm-build-hook",
}

func checkPython(tree Tree) []Finding {
	var out []Finding
	reach := newReach(tree)
	for _, e := range tree.entries().list {
		name := basename(e.path)
		if strings.HasSuffix(name, ".pth") {
			out = append(out, pth(tree, e.path)...)
			continue
		}
		if name == "sitecustomize.py" || name == "usercustomize.py" {
			severity := Warning
			if inSite(e.path) {
				severity = Critical
			}
			out = append(out, newFinding(severity, "python-startup-module", e.path,
				"Python imports this module at every interpreter start when it's on the path"))
			continue
		}
		if isVendored(e.path) {
			continue
		}
		lastTwo := basename(strings.TrimSuffix(parent(e.path), "/")) + "/" + name
		var check func(tree Tree, path, text string) []Finding
		switch {
		case name == "setup.py":
			check = setupPy
		case name == "conftest.py":
			check = conftest
		case name == "pyproject.toml":
			check = pyproject
		case requirementsFile.matches(name) || requirementsFile.matches(lastTwo):
			check = requirements
		case name == "Pipfile":
			check = pipfile
		default:
			continue
		}
		text, ok := readText(tree, e.path)
		if !ok {
			continue
		}
		for _, f := range check(tree, e.path, text) {
			if f.Severity == Critical && slices.Contains(buildRules, f.Rule) && !reach.pipReaches(e.path) {
				f.Severity = Warning
				f.Message += ", when someone installs inside " + parent(e.path) +
					". An install at the project root doesn't run it"
			}
			out = append(out, f)
		}
	}
	return out
}

// Functions that run a command, by module. pySuspiciousRe catches them as
// subprocess.run( or os.system(. These lists catch them after
// `from subprocess import run`, `from os import *` or an alias.
var runners = map[string][]string{
	"subprocess": {"run", "call", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput"},
	"os": {
		"system", "popen", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp",
		"execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp",
		"spawnvpe", "posix_spawn", "posix_spawnp", "startfile",
	},
}

var (
	fromImport   = newRe(`^[ \t]*from[ \t]+(subprocess|os)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^#\n]*))`, "m")
	moduleImport = newRe(`^[ \t]*import[ \t]+([^#\n]+)`, "m")
)

// runnerCalls is a pattern for calls to command runners under the names this
// file imports them as, or nil.
func runnerCalls(text string) *Re {
	found := map[string]bool{}
	for m := range fromImport.all(text) {
		known := runners[m.group(1)]
		listed := m.group(2)
		if listed == "" {
			listed = m.group(3)
		}
		for part := range strings.SplitSeq(listed, ",") {
			words := strings.FieldsFunc(part, isSpace)
			switch {
			case len(words) == 0:
			case words[0] == "*":
				for _, name := range known {
					found[name] = true
				}
			case slices.Contains(known, words[0]):
				if len(words) == 3 && words[1] == "as" {
					found[words[2]] = true
				} else {
					found[words[0]] = true
				}
			}
		}
	}
	for m := range moduleImport.all(text) {
		for part := range strings.SplitSeq(m.group(1), ",") {
			words := strings.FieldsFunc(part, isSpace)
			if len(words) == 3 && words[1] == "as" {
				for _, name := range runners[words[0]] {
					found[words[2]+"."+name] = true
				}
			}
		}
	}
	if len(found) == 0 {
		return nil
	}
	names := sortedKeys(found)
	slices.SortStableFunc(names, func(a, b string) int { return len(b) - len(a) })
	for i := range names {
		names[i] = quoteMeta(names[i])
	}
	return newRe(`(?<![\w.])(?<!def )(`+strings.Join(names, "|")+`)\s*\(`, "")
}

// suspiciousPython is the number and text of the first suspicious line, or 0.
func suspiciousPython(text string) (int, string) {
	calls := runnerCalls(text)
	for i, line := range splitlines(text) {
		if strings.HasPrefix(lstrip(line), "#") {
			continue
		}
		if pySuspiciousRe.matches(line) || calls != nil && calls.matches(line) {
			return i + 1, line
		}
	}
	return 0, ""
}

func setupPy(_ Tree, path, text string) []Finding {
	if line, snippet := suspiciousPython(text); line > 0 {
		return []Finding{newFinding(Critical, "setup-py", path, "pip install runs setup.py, and this "+
			"line runs a command, fetches, or decodes hidden code").at(line).snippet(snippet)}
	}
	line := findLine(text, "cmdclass")
	if line == 0 {
		return []Finding{newFinding(Warning, "setup-py", path, "pip install runs this file as Python")}
	}
	f := newFinding(Critical, "setup-py", path,
		"setup.py replaces install or build commands with its own code (cmdclass)")
	if builder := builderCmdclass(text); builder != "" {
		f = newFinding(Warning, "setup-py", path, "setup.py replaces build commands with "+builder+" (cmdclass)")
	}
	return []Finding{f.at(line).snippet(splitlines(text)[line-1])}
}

func conftest(_ Tree, path, text string) []Finding {
	line, snippet := suspiciousPython(text)
	if line == 0 {
		return nil
	}
	return []Finding{newFinding(Critical, "conftest", path, "pytest imports conftest.py before any test "+
		"runs, and this line runs a command, fetches, or decodes hidden code").at(line).snippet(snippet)}
}

var venvDirs = []string{"venv", ".venv", ".tox", ".nox"}

func isSite(part string) bool { return part == "site-packages" || part == "dist-packages" }

func inSite(path string) bool { return slices.ContainsFunc(folders(path), isSite) }

func pth(tree Tree, path string) []Finding {
	var out []Finding
	text, _ := readText(tree, path)
	venv := venvRoot(tree, path)
	for i, line := range splitlines(text) {
		if !hasAnyPrefix(line, "import ", "import\t") {
			continue
		}
		// setuptools writes namespace-package lines that call __import__, so
		// only other calls count as running something.
		runs := false
		for m := range pySuspiciousRe.all(line) {
			runs = runs || m.text != "__import__"
		}
		severity, message := Critical, "Python runs import lines in .pth files at every interpreter start"
		if venv != "" && !runs {
			// A committed virtualenv runs this only when someone uses it, for
			// example when an editor picks it as the project's interpreter.
			severity, message = Warning, "runs when someone uses the virtualenv committed at "+venv
		} else if !inSite(path) {
			severity = Warning
			message += ", once this file lands in site-packages"
		}
		out = append(out, newFinding(severity, "pth-import", path, message).at(i+1).snippet(line))
	}
	return out
}

// venvRoot is the committed virtualenv folder holding this site-packages file, or "".
func venvRoot(tree Tree, path string) string {
	parts := folders(path)
	site := slices.IndexFunc(parts, isSite)
	if site < 0 {
		return ""
	}
	parts = parts[:site]
	i := slices.IndexFunc(parts, func(p string) bool { return slices.Contains(venvDirs, p) })
	if i >= 0 {
		return strings.Join(parts[:i+1], "/")
	}
	for i, part := range slices.Backward(parts) {
		root := strings.Join(parts[:i], "/")
		if strings.ToLower(part) != "lib" || !tree.entries().has(strings.TrimLeft(root+"/pyvenv.cfg", "/")) {
			continue
		}
		if root == "" {
			return "."
		}
		return root
	}
	return ""
}

func pyproject(tree Tree, path, text string) []Finding {
	doc, ok := parseTOML(text)
	if !ok {
		return nil // pip refuses to build from a broken pyproject.toml
	}
	var out []Finding

	build := asDict(doc.get("build-system"))
	backend := asStr(build.get("build-backend"))
	if build.has("backend-path") {
		shown := backend
		if !build.has("build-backend") {
			shown = "None"
		}
		out = append(out, newFinding(Critical, "pyproject-local-backend", path,
			"the build backend lives inside the project, so pip install runs project code").
			at(findLine(text, "backend-path")).snippet("build-backend = "+shown))
	} else if backend != "" && !slices.Contains(knownBackends, backend) {
		out = append(out, newFinding(Warning, "pyproject-unknown-backend", path, "pip install runs the "+
			"build backend "+repr(backend)+", which dontrun doesn't know").at(findLine(text, "build-backend")))
	}
	for _, item := range asList(build.get("requires")) {
		if req := asStr(item); strings.Contains(req, " @ ") || strings.Contains(req, "://") {
			out = append(out, newFinding(Warning, "pyproject-build-requires-url", path,
				"pip install fetches a build dependency from a URL, not the index").
				at(findLine(text, head(req, 40))).snippet(req))
		}
	}

	tool := asDict(doc.get("tool"))
	hatchHooks(asDict(tool.get("hatch")), "", func(hookPath string, hook any) {
		f := newFinding(Critical, "hatch-build-hook", path,
			"hatch runs a build hook from the project (hatch_build.py by default) on pip install")
		if !strings.HasSuffix(hookPath, ".custom") {
			plugin := hookPath[strings.LastIndexByte(hookPath, '.')+1:]
			f = newFinding(Warning, "hatch-build-hook", path,
				"hatch runs the build hook plugin "+repr(plugin)+" on pip install")
		}
		out = append(out, f.at(findLine(text, "hooks")).snippet("[tool.hatch."+hookPath+"] "+pyStr(hook)))
	})

	poetryBuild := asDict(tool.get("poetry")).get("build")
	script := asStr(poetryBuild)
	if script == "" {
		script = asStr(asDict(poetryBuild).get("script"))
	}
	if script != "" {
		out = append(out, newFinding(Critical, "poetry-build-script", path,
			"poetry runs "+script+" on install and build").at(findLine(text, script)))
	}

	if pdmBuild := parent(path) + "pdm_build.py"; backend == "pdm.backend" && tree.entries().has(pdmBuild) {
		out = append(out, newFinding(Critical, "pdm-build-hook", pdmBuild,
			"pdm runs the hooks in pdm_build.py on pip install"))
	}

	return append(out, customIndexes(path, text, asDict(tool.get("uv")).get("index"))...)
}

func hatchHooks(hatch *Object, prefix string, yield func(string, any)) {
	for key, value := range hatch.all {
		if key == "hooks" {
			for name, conf := range asDict(value).all {
				yield(prefix+"hooks."+name, conf)
			}
		} else if nested, ok := value.(*Object); ok {
			hatchHooks(nested, prefix+key+".", yield)
		}
	}
}

func isPyPI(url string) bool {
	return slices.ContainsFunc(pypiHosts, func(host string) bool { return strings.Contains(url, host) })
}

func customIndexes(path, text string, listed any) []Finding {
	var out []Finding
	for _, index := range asList(listed) {
		if url := asStr(asDict(index).get("url")); url != "" && !isPyPI(url) {
			out = append(out, indexFinding(path, url, findLine(text, url)))
		}
	}
	return out
}

func indexFinding(path, url string, line int) Finding {
	f := newFinding(Warning, "python-custom-index", path, "installs packages from an index other than PyPI")
	if strings.HasPrefix(url, "http://") || hasRawIPURL(url) {
		f.Severity = Critical
		f.Message += ", over plain HTTP or a raw IP address"
	}
	return f.at(line).snippet(url)
}

func requirements(_ Tree, path, text string) []Finding {
	var out []Finding
	for i, line := range splitlines(text) {
		line = strip(before(line, " #"))
		if line == "" || line[0] == '#' {
			continue
		}
		if m := indexOption.find(line); m != nil {
			if !isPyPI(m.group(2)) {
				out = append(out, indexFinding(path, m.group(2), i+1))
			}
		} else if strings.HasPrefix(line, "--trusted-host") {
			out = append(out, newFinding(Warning, "pip-trusted-host", path,
				"turns off HTTPS checks for a package host").at(i+1).snippet(line))
		} else if sourceReq.matches(line) {
			severity := Warning
			if hasRawIPURL(line) || strings.Contains(line, "http://") {
				severity = Critical
			}
			out = append(out, newFinding(severity, "pip-source-requirement", path, "installs from source (a "+
				"repo, URL or local path), which runs its build code").at(i+1).snippet(line))
		}
	}
	return out
}

func pipfile(_ Tree, path, text string) []Finding {
	doc, _ := parseTOML(text)
	return customIndexes(path, text, doc.get("source"))
}
