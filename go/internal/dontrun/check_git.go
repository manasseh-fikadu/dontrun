package dontrun

import (
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

// gitDirs is every .git folder path, such as .git or Python/.git, sorted.
//
// Zips often wrap the project in a top-level folder (Python/.git/...), and a
// project can hold nested repos, so checks never assume .git sits at the root.
func gitDirs(tree Tree) []string {
	found := map[string]bool{}
	for _, e := range tree.entries().list {
		parts := folders(e.path)
		// Stop at the first .git: anything deeper is git's own data.
		if i := slices.Index(parts, ".git"); i >= 0 {
			found[strings.Join(parts[:i+1], "/")] = true
		}
	}
	return sortedKeys(found)
}

func sortedKeys[V any](set map[string]V) []string {
	var out []string
	for key := range set {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

// childrenOf are the paths of the entries directly inside folder.
func childrenOf(tree Tree, folder string) []string {
	var out []string
	for _, e := range tree.entries().list {
		if rest, ok := strings.CutPrefix(e.path, folder+"/"); ok && !strings.Contains(rest, "/") {
			out = append(out, e.path)
		}
	}
	slices.Sort(out)
	return out
}

// workTree is the project folder a .git folder belongs to, as a prefix ("" or "a/b/").
func workTree(gitDir string) string { return strings.TrimSuffix(gitDir, ".git") }

// resolve joins a relative path setting onto base. It's "" if absolute or
// outside the tree.
func resolve(base, value string) string {
	value = strings.ReplaceAll(strip(value), `\`, "/")
	_, size := utf8.DecodeRuneInString(value)
	if value == "" || strings.ContainsRune("/~$", rune(value[0])) || strings.HasPrefix(value[size:], ":") {
		return ""
	}
	joined := path.Clean(base + value)
	if joined == "." || joined == ".." || strings.HasPrefix(joined, "../") {
		return ""
	}
	return joined
}

// hooksPath is core.hooksPath from the repo's config, as a tree path, if it
// points inside.
func hooksPath(tree Tree, gitDir string) string {
	text, ok := readText(tree, gitDir+"/config")
	if !ok {
		return ""
	}
	config, err := parseConfig(text)
	if err != nil {
		return ""
	}
	for _, section := range config.sections {
		if len(section.name) != 1 || !strings.EqualFold(section.name[0], "core") {
			continue
		}
		for _, item := range section.items {
			if strings.EqualFold(string(item.key), "hookspath") {
				return resolve(workTree(gitDir), decode(item.value))
			}
		}
	}
	return ""
}

// hookTriggers is from githooks(5). It finishes "git runs this hook ...".
var hookTriggers = map[string]string{
	"applypatch-msg":        "on git am",
	"pre-applypatch":        "on git am",
	"post-applypatch":       "on git am",
	"pre-commit":            "on git commit",
	"prepare-commit-msg":    "on git commit",
	"commit-msg":            "on git commit",
	"post-commit":           "on git commit",
	"pre-merge-commit":      "on git merge",
	"pre-rebase":            "on git rebase",
	"post-checkout":         "on git checkout and git switch",
	"post-merge":            "on git merge and git pull",
	"pre-push":              "on git push",
	"pre-receive":           "when someone pushes to this repo",
	"update":                "when someone pushes to this repo",
	"proc-receive":          "when someone pushes to this repo",
	"post-receive":          "when someone pushes to this repo",
	"post-update":           "when someone pushes to this repo",
	"push-to-checkout":      "when someone pushes to this repo",
	"reference-transaction": "whenever a ref changes: commit, checkout, fetch and more",
	"pre-auto-gc":           "on git gc --auto, which commit, merge and fetch start",
	"post-rewrite":          "on git commit --amend and git rebase",
	"sendemail-validate":    "on git send-email",
	"fsmonitor-watchman":    "on git status and most other commands, if core.fsmonitor names it",
	"post-index-change":     "whenever git writes the index: status, add, checkout and more",
	"p4-changelist":         "on git p4 submit",
	"p4-prepare-changelist": "on git p4 submit",
	"p4-post-changelist":    "on git p4 submit",
	"p4-pre-submit":         "on git p4 submit",
}

func checkGitHooks(tree Tree) []Finding {
	var out []Finding
	// A normal clone never brings .git/hooks along, so any hook shipped there
	// was put there on purpose: always critical.
	committed := map[string]bool{}
	for _, gitDir := range gitDirs(tree) {
		for _, path := range childrenOf(tree, gitDir+"/hooks") {
			// git never runs *.sample files.
			if !strings.HasSuffix(path, ".sample") {
				out = append(out, hookFinding(tree, path))
			}
		}
		if folder := hooksPath(tree, gitDir); folder != "" {
			committed[folder] = true
		}
	}

	// Hook folders committed to the project (core.hooksPath targets, husky)
	// are normal; report only hooks in them that look like they fetch or decode.
	for _, e := range tree.entries().list {
		folder := strings.TrimSuffix(parent(e.path), "/")
		isHusky := basename(folder) == ".husky" || strings.HasSuffix(folder, ".husky/_")
		if isHusky && !isVendored(e.path) {
			committed[folder] = true
		}
	}
	for _, folder := range sortedKeys(committed) {
		for _, path := range childrenOf(tree, folder) {
			when, ok := hookTriggers[basename(path)]
			if !ok {
				continue
			}
			text, ok := readText(tree, path)
			if !ok || !suspicious(text) {
				continue
			}
			f := newFinding(Critical, "git-hook-committed", path,
				"this project installs it as a git hook, which runs "+when)
			for i, line := range splitlines(text) {
				if suspicious(line) {
					f = f.at(i + 1).snippet(line)
					break
				}
			}
			out = append(out, f)
		}
	}
	return out
}

func hookFinding(tree Tree, path string) Finding {
	f := newFinding(Warning, "git-hook-unknown", path, "file in the hooks folder with a name git "+
		"doesn't run; check whether another hook calls it")
	if when, ok := hookTriggers[basename(path)]; ok {
		f = newFinding(Critical, "git-hook", path, "git runs this hook "+when)
	}
	if entry, _ := tree.entries().get(path); !entry.isFile() {
		f.Snippet = new("symlink to " + *entry.link)
		return f
	}
	text, _ := readText(tree, path)
	if line, snippet := pickLine(text); line > 0 {
		f = f.at(line).snippet(snippet)
	}
	return f
}

// Config files git reads from inside the repo. config.worktree applies when
// extensions.worktreeConfig is on.
var gitConfigFiles = []string{"config", "config.worktree"}

type configRule struct {
	pattern  *Re
	when     string
	severity Severity
}

// Names are section(.subsection).key with section and key lowercased, since
// git compares those case-insensitively. Subsections keep their case.
var configRules = []configRule{
	{fullRe(`core\.fsmonitor`, ""), "on git status and most other commands, and on cd if your shell prompt shows git status", Critical},
	{fullRe(`core\.hookspath`, ""), "on every hook event, from the folder it names", Critical},
	{fullRe(`core\.pager`, ""), "on git log, diff and show", Critical},
	{fullRe(`pager\..+`, ""), "when the named git command pages its output", Critical},
	{fullRe(`core\.sshcommand`, ""), "on fetch, pull and push over SSH", Critical},
	{fullRe(`core\.gitproxy`, ""), "on fetch over the git:// protocol", Critical},
	{fullRe(`core\.askpass`, ""), "when git asks for a password", Critical},
	{fullRe(`core\.editor`, ""), "on git commit, tag and rebase -i", Critical},
	{fullRe(`sequence\.editor`, ""), "on git rebase -i", Critical},
	{fullRe(`credential(\..+)?\.helper`, ""), "on fetch, pull and push that need credentials", Critical},
	{fullRe(`filter\..+\.(smudge|clean|process)`, ""), "on checkout, add and status, for files that .gitattributes assigns to the filter", Critical},
	{fullRe(`diff\.external`, ""), "on git diff", Critical},
	{fullRe(`diff\..+\.(textconv|command)`, ""), "on git diff and log -p, for files that .gitattributes assigns to it", Critical},
	{fullRe(`merge\..+\.driver`, ""), "on merges, for files that .gitattributes assigns to it", Critical},
	{fullRe(`gpg(\..+)?\.program`, ""), "on signed commits and tags, and on git log --show-signature", Critical},
	{fullRe(`remote\..+\.(uploadpack|receivepack)`, ""), "on fetch and push to that remote", Critical},
	{fullRe(`interactive\.difffilter`, ""), "on git add -p", Critical},
	{fullRe(`(difftool|mergetool)\..+\.cmd`, ""), "on git difftool and mergetool", Warning},
	{fullRe(`browser\..+\.(cmd|path)|web\.browser`, ""), "on git help --web and instaweb", Warning},
	{fullRe(`core\.worktree`, ""), "it moves the working tree somewhere else", Warning},
}

var booleans = []string{"", "true", "false", "yes", "no", "on", "off", "1", "0"}

// A pager or editor set to one of these is odd in a repo's config but harmless.
var plainPrograms = fullRe(`(less|more|cat|vi|vim|nvim|nano|emacs|code --wait)( -[A-Za-z]+)*`, "")

// Keys worth a look when the file doesn't parse.
var fallbackKeys = matchRe(
	`\s*(fsmonitor|hookspath|pager|sshcommand|gitproxy|askpass|editor|helper|smudge|clean|`+
		`process|external|textconv|command|driver|program|uploadpack|receivepack|path)\s*=`, "i")

// checkGitConfig finds keys in .git/config that make git run a command.
//
// A repo's own config is trusted by git, so a key like core.fsmonitor runs its
// value on git status. That is why dontrun never runs git on a scanned repo.
func checkGitConfig(tree Tree) []Finding {
	var out []Finding
	for _, gitDir := range gitDirs(tree) {
		for _, name := range gitConfigFiles {
			path := gitDir + "/" + name
			if text, ok := readText(tree, path); ok {
				out = append(out, checkConfigFile(path, text)...)
			}
		}
	}
	return out
}

func checkConfigFile(path, text string) []Finding {
	var out []Finding
	lines := splitlines(text)
	config, err := parseConfig(text)
	if err != nil {
		out = append(out, newFinding(Warning, "git-config-unparsable", path, "dontrun can't parse this "+
			"config ("+err.Error()+"); git would refuse it too. Lines that look like command settings follow."))
		for i, line := range lines {
			if fallbackKeys.matches(line) {
				out = append(out, newFinding(Warning, "git-config-suspicious-line", path,
					"line looks like a command setting").at(i+1).snippet(line))
			}
		}
		return out
	}
	for _, section := range config.sections {
		prefix := strings.ToLower(section.name[0]) + "."
		if len(section.name) > 1 {
			prefix += decode([]byte(section.name[1])) + "."
		}
		for _, item := range section.items {
			key, value := string(item.key), decode(item.value)
			name := prefix + strings.ToLower(key)
			severity, rule, message := judgeConfig(name, value)
			if rule != "" {
				out = append(out, newFinding(severity, rule, path, message).
					at(keyLine(lines, key)).snippet(name+" = "+value))
			}
		}
	}
	return out
}

// judgeConfig returns an empty rule if the key is fine.
func judgeConfig(name, value string) (severity Severity, rule, message string) {
	if alias, ok := strings.CutPrefix(name, "alias."); ok {
		if !strings.HasPrefix(lstrip(value), "!") {
			return 0, "", ""
		}
		return Warning, "git-config-shell-alias", "alias runs a shell command when you type git " + alias
	}
	if name == "include.path" || strings.HasPrefix(name, "includeif.") && strings.HasSuffix(name, ".path") {
		return Warning, "git-config-include", "loads more config from another file; dontrun doesn't follow includes yet"
	}
	i := slices.IndexFunc(configRules, func(r configRule) bool { return r.pattern.matches(name) })
	if i < 0 {
		return 0, "", ""
	}
	value, severity = strip(value), configRules[i].severity
	switch name {
	case "core.fsmonitor":
		if slices.Contains(booleans, strings.ToLower(value)) {
			return 0, "", "" // true/false selects git's built-in daemon, not a command
		}
	case "core.pager", "core.editor", "sequence.editor":
		if plainPrograms.matches(value) {
			severity = Warning
		}
	case "core.hookspath":
		if folder := strings.TrimRight(value, "/"); folder == ".husky" || folder == ".husky/_" {
			severity = Warning
		}
		return severity, "git-config-command", "git runs hooks from the folder this names instead of .git/hooks"
	}
	return severity, "git-config-command", "git runs this value as a command " + configRules[i].when
}

func keyLine(lines []string, key string) int {
	pattern := matchRe(`\s*`+quoteMeta(key)+`\s*(=|$)`, "i")
	return slices.IndexFunc(lines, pattern.matches) + 1
}

// Drivers that need no config, or that are too common to report. Built-in
// diff drivers only change hunk headers; they never run a command. merge=ours
// is a common convention that users define as `git config merge.ours.driver true`.
var knownDrivers = map[string][]string{
	"filter": {"lfs"},
	"merge":  {"lfs", "text", "binary", "union", "ours"},
	"diff": {
		"lfs", "ada", "bash", "bibtex", "cpp", "csharp", "css", "dts", "elixir", "fortran",
		"fountain", "golang", "html", "java", "kotlin", "markdown", "matlab", "objc", "pascal",
		"perl", "php", "python", "ruby", "rust", "scheme", "tex", "astextplain",
	},
}

var driverAttr = newRe(`(?<![\w-])(filter|diff|merge)=([^\s]+)`, "")

// Files bigger than this aren't searched for driver definitions.
const definitionMax = 1024 * 1024

// checkGitFiles looks at .gitattributes and .gitmodules: committed files that
// steer what git runs.
func checkGitFiles(tree Tree) []Finding {
	var out []Finding
	defined := &definitions{tree: tree}
	for _, e := range tree.entries().list {
		if isVendored(e.path) {
			continue
		}
		name := basename(e.path)
		if name == ".gitattributes" || strings.HasSuffix(e.path, ".git/info/attributes") {
			out = append(out, attributes(tree, e.path, defined)...)
		} else if name == ".gitmodules" {
			out = append(out, modules(tree, e.path)...)
		}
	}
	return out
}

// definitions finds files in the tree that define a driver.
//
// A repo can't ship git config that git reads on clone, so a driver runs a
// command only if some config defines it. That config comes from a setup
// script, a doc that says which `git config` line to run, or a shipped
// .git/config. With none of those in the tree, the attribute does nothing
// unless the user's own config already has the driver. Reading every file is
// slow, so it happens once, and only when an unknown driver shows up.
type definitions struct {
	tree   Tree
	texts  []string
	loaded bool
}

func (d *definitions) has(kind, driver string) bool {
	if !d.loaded {
		d.load()
	}
	dotted := strings.ToLower(kind + "." + driver + ".")
	section := newRe(`\[\s*`+kind+`\s+"`+quoteMeta(driver)+`"\s*\]`, "i")
	return slices.ContainsFunc(d.texts, func(text string) bool {
		return strings.Contains(text, dotted) || section.matches(text)
	})
}

func (d *definitions) load() {
	d.loaded = true
	for _, e := range d.tree.entries().list {
		if !e.isFile() || isVendored(e.path) || e.size > definitionMax {
			continue
		}
		if basename(e.path) == ".gitattributes" || strings.Contains("/"+e.path, "/.git/objects/") {
			continue
		}
		data, ok := d.tree.read(e.path)
		if ok && !slices.Contains(data[:min(len(data), 8000)], 0) {
			d.texts = append(d.texts, strings.ToLower(decode(data)))
		}
	}
}

func attributes(tree Tree, path string, defined *definitions) []Finding {
	var out []Finding
	text, _ := readText(tree, path)
	for i, line := range splitlines(text) {
		line = strip(line)
		if line == "" || line[0] == '#' {
			continue
		}
		for m := range driverAttr.all(line) {
			kind, driver := m.group(1), m.group(2)
			if slices.Contains(knownDrivers[kind], driver) || !defined.has(kind, driver) {
				continue
			}
			out = append(out, newFinding(Warning, "gitattributes-driver", path, "assigns files to the "+
				kind+" driver "+repr(driver)+", and a file in the project defines "+kind+"."+driver+
				". git runs that driver's command on checkout, diff or merge once a git config holds "+
				"the definition.").at(i+1).snippet(line))
		}
	}
	return out
}

func modules(tree Tree, path string) []Finding {
	text, _ := readText(tree, path)
	config, err := parseConfig(text)
	if err != nil {
		return nil // git refuses it too
	}
	var out []Finding
	lines := splitlines(text)
	for _, section := range config.sections {
		if !strings.EqualFold(section.name[0], "submodule") || len(section.name) < 2 {
			continue
		}
		for _, item := range section.items {
			key, value := strings.ToLower(string(item.key)), strip(decode(item.value))
			severity, message := judgeModule(key, value)
			if message == "" {
				continue
			}
			line := slices.IndexFunc(lines, func(l string) bool {
				return strings.Contains(strings.ToLower(l), key) && strings.Contains(l, value)
			})
			out = append(out, newFinding(severity, "gitmodules", path, message).
				at(line+1).snippet(key+" = "+value))
		}
	}
	return out
}

// judgeModule returns an empty message if the setting is fine.
func judgeModule(key, value string) (Severity, string) {
	switch key {
	case "path":
		parts := strings.Split(strings.ReplaceAll(value, `\`, "/"), "/")
		escapes := slices.ContainsFunc(parts, func(p string) bool {
			return p == ".." || strings.ToLower(p) == ".git"
		})
		if strings.HasPrefix(value, "/") || escapes {
			return Critical, "submodule path escapes the project or points into .git; old git versions " +
				"write hooks through paths like this"
		}
	case "url":
		if strings.HasPrefix(value, "-") {
			return Critical, "submodule URL starts with '-', which old git versions pass to ssh as an option"
		}
		if hasAnyPrefix(strings.ToLower(value), "ext::", "fd::") {
			return Warning, "submodule URL uses a transport that runs a command; git blocks it unless " +
				"protocol.allow lets it through"
		}
	case "update":
		if strings.HasPrefix(value, "!") {
			return Warning, "submodule update runs a shell command; current git ignores this in .gitmodules"
		}
	}
	return 0, ""
}
