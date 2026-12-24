package dontrun

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"
)

// `dontrun harden`: check the user's own settings that block these attacks.
//
// It reads only the user's config files, such as ~/.gitconfig, the editors' user
// settings.json, ~/.npmrc and the shell's startup files. It never reads a project,
// never runs git or any other program, and never writes anything.

const maxConfigSize = 1024 * 1024

const (
	statusOK         = "ok"
	statusMissing    = "missing"
	statusRisky      = "risky"
	statusUnreadable = "unreadable"
)

type check struct {
	setting, status, current, blocks, breaks, fix, file string
}

// area is a tool and its checks.
type area struct {
	name      string
	installed bool
	checks    []check
}

func home() string { return pathStr(os.Getenv("HOME")) }

func join(folder string, names ...string) string {
	return pathStr(folder + "/" + strings.Join(names, "/"))
}

// envFolder is the folder a variable names, or a default inside the home folder.
func envFolder(name, inHome string) string {
	if value := os.Getenv(name); value != "" {
		return pathStr(value)
	}
	return join(home(), inHome)
}

func xdgConfig() string { return envFolder("XDG_CONFIG_HOME", ".config") }

// installed is shutil.which(name) is not None.
func installed(name string) bool {
	names := []string{name}
	if runtime.GOOS == "windows" {
		names = []string{name + ".exe", name + ".cmd", name + ".bat"}
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		for _, name := range names {
			info, err := os.Stat(filepath.Join(dir, name))
			if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
				return true
			}
		}
	}
	return false
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// harden is every area with its checks.
func harden() []area {
	areas := []area{{"git", true, gitSettings()}}
	add := func(name string, installed bool, checks func() []check) {
		a := area{name: name, installed: installed}
		if installed {
			a.checks = checks()
		}
		areas = append(areas, a)
	}
	one := func(f func() check) func() []check { return func() []check { return []check{f()} } }
	for _, e := range editors {
		dir := editorDir(e.folder)
		add(e.name, isDir(dir), func() []check { return editorChecks(e, dir) })
	}
	add("Shell prompt", true, promptChecks)
	add("npm", installed("npm"), one(npmCheck))
	add("Yarn", installed("yarn"), one(yarnCheck))
	add("direnv", installed("direnv"), one(direnvCheck))
	add("mise", installed("mise"), one(miseCheck))
	claudeDir := join(home(), ".claude")
	add("Claude Code", isDir(claudeDir) || installed("claude"), func() []check { return claudeChecks(claudeDir) })
	codexDir := envFolder("CODEX_HOME", ".codex")
	add("Codex", isDir(codexDir) || installed("codex"), one(func() check { return codexCheck(codexDir) }))
	return areas
}

func smallFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() <= maxConfigSize
}

// readSmall is a config file's text, or false if it's missing, unreadable or too big.
func readSmall(path string) (string, bool) {
	if !smallFile(path) {
		return "", false
	}
	data, err := os.ReadFile(path)
	return decode(data), err == nil
}

// readTOML parses a TOML file. It's false if the file exists but doesn't parse.
func readTOML(path string) (*Object, bool) {
	text, ok := readSmall(path)
	if !ok {
		return emptyObject, true
	}
	return parseTOML(text)
}

func isWithin(path, folder string) bool {
	return path == folder || strings.HasPrefix(path, strings.TrimSuffix(folder, "/")+"/")
}

// broad reports whether a trusted path covers the home folder, its parents, or
// the folders where downloads and unzipped attachments land.
func broad(raw string) bool {
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		raw = home() + raw[1:]
	}
	path := pathStr(raw)
	if !strings.HasPrefix(path, "/") {
		return false
	}
	return isWithin(home(), path) ||
		isWithin(path, join(home(), "Downloads")) || isWithin(path, join(home(), "Desktop"))
}

// git ------------------------------------------------------------------------

const hooksFolder = "~/.config/git/no-hooks"

// gitConfigPaths are the global config files in the order git reads them; later
// ones win.
func gitConfigPaths() []string {
	if path := os.Getenv("GIT_CONFIG_GLOBAL"); path != "" {
		return []string{expandUser(pathStr(path))}
	}
	return []string{join(xdgConfig(), "git", "config"), join(home(), ".gitconfig")}
}

// gitValue is the value, the file it came from, and whether any file failed to parse.
func gitValue(section, key string) (value, file string, failed bool) {
	paths := gitConfigPaths()
	file = paths[len(paths)-1]
	for _, path := range paths {
		if !isFile(path) {
			continue
		}
		// Follows include.path. includeIf conditions such as gitdir: depend
		// on a repo, and there is none here, so they count as false.
		config, err := configFromPath(path)
		if err != nil {
			failed = true
			continue
		}
		if raw, ok := config.get(section, key); ok {
			value, file = decode(raw), path
		}
	}
	return value, file, failed
}

func gitSettings() []check {
	status := func(failed, ok bool) string {
		switch {
		case failed:
			return statusUnreadable
		case ok:
			return statusOK
		}
		return statusMissing
	}
	hooks, hooksFile, hooksFailed := gitValue("core", "hooksPath")
	bare, bareFile, bareFailed := gitValue("safe", "bareRepository")
	return []check{
		{
			setting: "core.hooksPath (global)",
			status:  status(hooksFailed, hooks != ""),
			current: cmp.Or(hooks, "not set"),
			blocks:  "hooks in the .git/hooks folder of a repo that came in a zip",
			breaks:  "pre-commit and lefthook refuse to install while it's set; husky keeps working",
			fix:     "mkdir -p " + hooksFolder + " && git config --global core.hooksPath " + hooksFolder,
			file:    hooksFile,
		},
		{
			setting: "safe.bareRepository = explicit",
			status:  status(bareFailed, bare == "explicit"),
			current: cmp.Or(bare, "not set"),
			blocks:  "a bare repo hidden inside a project, whose config runs a command when git uses it",
			breaks:  "tools that work in bare repos must pass --git-dir",
			fix:     "git config --global safe.bareRepository explicit",
			file:    bareFile,
		},
	}
}

// Editors --------------------------------------------------------------------

type editor struct {
	name, folder string
	// What the editor does when the user hasn't set the key. nil when we
	// haven't checked the editor's own defaults.
	tasksDefault, trustDefault any
}

var editors = []editor{
	// VS Code 1.151: "off", but it asks once per folder while the key is unset.
	{"VS Code", "Code", "ask", true},
	// Cursor 3.34: "on" and trust off, so folder-open tasks run with no prompt.
	{"Cursor", "Cursor", "on", false},
	{"Windsurf", "Windsurf", nil, nil},
	{"VSCodium", "VSCodium", nil, nil},
}

func editorDir(folder string) string {
	base := xdgConfig()
	switch cmp.Or(testHook("DONTRUN_TEST_PLATFORM"), runtime.GOOS) {
	case "darwin":
		base = join(home(), "Library", "Application Support")
	case "windows", "win32":
		base = envFolder("APPDATA", "AppData/Roaming")
	}
	return join(base, folder, "User")
}

var (
	jsoncTokens   = newRe(`"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/`, "s")
	trailingComma = newRe(`,(\s*[}\]])`, "")
)

// parseSettings parses JSON with comments and trailing commas, as VS Code
// allows. It's false if the text isn't an object.
func parseSettings(text string) (*Object, bool) {
	var plain strings.Builder
	last := 0
	for m := range jsoncTokens.all(text) {
		plain.WriteString(text[last:m.start])
		if m.text[0] == '"' {
			plain.WriteString(m.text)
		} else {
			plain.WriteByte(' ')
		}
		last = m.end
	}
	plain.WriteString(text[last:])
	// Trailing commas, outside strings.
	value, ok := parseJSON(outsideStrings(plain.String(), func(part string) string {
		return trailingComma.replaceAll(part, "$1")
	}))
	_, isObject := value.(*Object)
	return asDict(value), ok && isObject
}

// setting looks up a dotted key, written flat or as nested objects.
func setting(settings *Object, key string) any {
	if settings.has(key) {
		return settings.get(key)
	}
	parts := strings.Split(key, ".")
	for _, part := range parts[:len(parts)-1] {
		settings = asDict(settings.get(part))
	}
	return settings.get(parts[len(parts)-1])
}

func editorChecks(e editor, dir string) []check {
	path := join(dir, "settings.json")
	settings, readable := emptyObject, true
	if isFile(path) {
		readable = false
		if data, err := os.ReadFile(path); err == nil && smallFile(path) && utf8.Valid(data) {
			settings, readable = parseSettings(string(data))
		}
	}
	status := func(status string) string {
		if !readable {
			return statusUnreadable
		}
		return status
	}

	tasks := setting(settings, "task.allowAutomaticTasks")
	// Unset in VS Code: it asks once per folder, and one click on Allow runs
	// every folder-open task in that folder from then on. Unset in an editor
	// whose default we haven't checked: set it to be sure.
	tasksStatus := statusMissing
	switch cmpOrAny(tasks, e.tasksDefault) {
	case "off":
		tasksStatus = statusOK
	case "on":
		tasksStatus = statusRisky
	}
	trust := setting(settings, "security.workspace.trust.enabled")
	trustStatus := statusMissing
	switch cmpOrAny(trust, e.trustDefault) {
	case true:
		trustStatus = statusOK
	case false:
		trustStatus = statusRisky
	}
	return []check{
		{
			setting: `task.allowAutomaticTasks = "off"`,
			status:  status(tasksStatus),
			current: shown(tasks, e.tasksDefault),
			blocks:  ".vscode/tasks.json tasks that run when the folder opens",
			breaks:  "a project's legitimate watch task has to be started by hand",
			fix:     `set "task.allowAutomaticTasks": "off" in ` + path,
			file:    path,
		},
		{
			setting: "security.workspace.trust.enabled = true",
			status:  status(trustStatus),
			current: shown(trust, e.trustDefault),
			blocks:  "tasks, debug configs and extension settings from folders you haven't trusted",
			breaks:  "you're asked whether to trust each new folder",
			fix:     `set "security.workspace.trust.enabled": true in ` + path,
			file:    path,
		},
	}
}

// cmpOrAny is value, or fallback when value is null. Lists and objects, which
// can't be compared, become "".
func cmpOrAny(value, fallback any) any {
	switch value.(type) {
	case nil:
		return fallback
	case string, bool:
		return value
	}
	return ""
}

func shown(value, fallback any) string {
	switch {
	case value != nil:
		return dumpsLine(value)
	case fallback == nil:
		return "not set"
	case fallback == "ask":
		return "not set (asks once per folder)"
	}
	return "not set (defaults to " + dumpsLine(fallback) + ")"
}

// Shell prompt ---------------------------------------------------------------
//
// A prompt that runs `git status` in every repo you cd into also runs the
// repo's own core.fsmonitor command, so a zip's .git/config runs on cd. Tested
// 2026-12-23: oh-my-zsh's default theme (through parse_git_dirty) and bash's
// __git_ps1 with GIT_PS1_SHOWDIRTYSTATE run it; powerlevel10k, which reads the
// repo with its own gitstatusd, and plain __git_ps1 don't.

var (
	activeLine = newRe(`^[ \t]*[^#\s].*$`, "m")
	omzSource  = newRe(`(source|\.)\s+\S*oh-my-zsh\.sh`, "")
	zshTheme   = newRe(`^\s*ZSH_THEME=["']?([^"'\s]*)`, "m")
	ps1Dirty   = newRe(`^\s*(export\s+)?GIT_PS1_SHOWDIRTYSTATE=\S`, "m")
)

func lastMatch(pattern *Re, text string) *Match {
	var last *Match
	for m := range pattern.all(text) {
		last = m
	}
	return last
}

// activeLines is only the lines of a startup file that aren't comments.
func activeLines(path string) string {
	text, _ := readSmall(path)
	var lines []string
	for m := range activeLine.all(text) {
		lines = append(lines, m.text)
	}
	return strings.Join(lines, "\n")
}

func promptChecks() []check {
	prompt := func(status, current, breaks, fix, file string) check {
		return check{
			setting: "a prompt that doesn't run git status on cd",
			status:  status,
			current: current,
			blocks:  "a .git/config in an unzipped folder running a command as soon as you cd into it",
			breaks:  breaks,
			fix:     fix,
			file:    file,
		}
	}
	var out []check
	zshrc := join(envFolder("ZDOTDIR", ""), ".zshrc")
	if zsh := activeLines(zshrc); omzSource.matches(zsh) {
		theme := "robbyrussell"
		if m := lastMatch(zshTheme, zsh); m != nil {
			theme = m.group(1)
		}
		hideDirty, _, _ := gitValue("oh-my-zsh", "hide-dirty")
		status, current := statusRisky, "oh-my-zsh with "+cmp.Or(theme, "no theme")
		if strings.Contains(theme, "powerlevel10k") {
			status = statusOK
		} else if hideDirty == "1" {
			status = statusMissing
			current = "oh-my-zsh with " + theme + ", oh-my-zsh.hide-dirty is 1, but a repo can set it back"
		}
		out = append(out, prompt(status, current, "switching themes changes how your prompt looks",
			"use the powerlevel10k theme, which reads git status without running git, or "+
				"git config --global oh-my-zsh.hide-dirty 1 (a repo's own config can undo this one)", zshrc))
	}
	for _, name := range []string{".bashrc", ".bash_profile"} {
		if path := join(home(), name); ps1Dirty.matches(activeLines(path)) {
			out = append(out, prompt(statusRisky, "GIT_PS1_SHOWDIRTYSTATE is set for __git_ps1",
				"the prompt no longer marks repos with uncommitted changes",
				"remove GIT_PS1_SHOWDIRTYSTATE from "+path, path))
		}
	}
	if out == nil {
		out = append(out, prompt(statusOK, "no oh-my-zsh, and no __git_ps1 dirty state", "", "", zshrc))
	}
	return out
}

// direnv and mise ------------------------------------------------------------

// broadOf is the broad paths, joined, or "".
func broadOf(paths []string) string {
	return strings.Join(slices.DeleteFunc(paths, func(p string) bool { return !broad(p) }), ", ")
}

func stringsIn(value any) []string {
	var out []string
	for _, item := range asList(value) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// broadStatus is the status and current value of a setting that lists trusted paths.
func broadStatus(name, found string, parsed bool, none string) (string, string) {
	switch {
	case found != "":
		return statusRisky, name + " " + found
	case !parsed:
		return statusUnreadable, "doesn't parse"
	}
	return statusOK, none
}

func direnvCheck() check {
	path := join(xdgConfig(), "direnv", "direnv.toml")
	if dir := os.Getenv("DIRENV_CONFIG"); dir != "" {
		path = join(pathStr(dir), "direnv.toml")
	}
	config, ok := readTOML(path)
	prefixes := stringsIn(asDict(config.get("whitelist")).get("prefix"))
	status, current := broadStatus("whitelist prefix", broadOf(prefixes), ok, "no broad whitelist")
	return check{
		setting: "no whitelist prefix over home, Downloads or Desktop",
		status:  status,
		current: current,
		blocks:  ".envrc files that load without direnv allow",
		breaks:  "you run direnv allow once per project",
		fix:     "remove the broad prefix from [whitelist] in " + path,
		file:    path,
	}
}

func miseCheck() check {
	path := join(xdgConfig(), "mise", "config.toml")
	if dir := os.Getenv("MISE_CONFIG_DIR"); dir != "" {
		path = join(pathStr(dir), "config.toml")
	}
	config, ok := readTOML(path)
	listed := stringsIn(asDict(config.get("settings")).get("trusted_config_paths"))
	listed = append(listed, strings.Split(os.Getenv("MISE_TRUSTED_CONFIG_PATHS"), string(os.PathListSeparator))...)
	status, current := broadStatus("trusted_config_paths", broadOf(listed), ok, "no broad trusted path")
	return check{
		setting: "no trusted_config_paths over home, Downloads or Desktop",
		status:  status,
		current: current,
		blocks:  "mise config files whose tasks and env load without mise trust",
		breaks:  "you run mise trust once per project",
		fix:     "remove the broad path from trusted_config_paths in " + path,
		file:    path,
	}
}

// AI coding agents -----------------------------------------------------------

func claudeChecks(dir string) []check {
	path := join(dir, "settings.json")
	settings, readable := emptyObject, true
	if text, ok := readSmall(path); ok {
		settings, readable = parseSettings(text)
	}
	status := func(risky bool) string {
		switch {
		case !readable:
			return statusUnreadable
		case risky:
			return statusRisky
		}
		return statusOK
	}
	mcp := settings.get("enableAllProjectMcpServers")
	mode := setting(settings, "permissions.defaultMode")
	return []check{
		{
			setting: "enableAllProjectMcpServers is not true",
			status:  status(mcp == true),
			current: shown(mcp, nil),
			blocks:  "MCP servers listed in a project's .mcp.json starting without asking",
			breaks:  "you approve each project's servers once",
			fix:     `remove "enableAllProjectMcpServers": true from ` + path,
			file:    path,
		},
		{
			setting: `permissions.defaultMode is not "bypassPermissions"`,
			status:  status(mode == "bypassPermissions"),
			current: shown(mode, nil),
			blocks:  "commands a project's files talk the agent into running, without a prompt",
			breaks:  "the agent asks before running commands",
			fix:     `remove "defaultMode": "bypassPermissions" from ` + path,
			file:    path,
		},
	}
}

func codexCheck(dir string) check {
	path := join(dir, "config.toml")
	settings, ok := readTOML(path)
	approval, sandbox := settings.get("approval_policy"), settings.get("sandbox_mode")
	status := statusOK
	if !ok {
		status = statusUnreadable
	} else if approval == "never" && sandbox == "danger-full-access" {
		status = statusRisky
	}
	return check{
		setting: "not approval_policy never with sandbox_mode danger-full-access",
		status:  status,
		current: "approval_policy " + shown(approval, nil) + ", sandbox_mode " + shown(sandbox, nil),
		blocks:  "commands a project's files talk the agent into running, with no sandbox",
		breaks:  "the agent asks before leaving its sandbox",
		fix:     "remove approval_policy and sandbox_mode from " + path + ", or set a sandbox",
		file:    path,
	}
}

// Package managers -----------------------------------------------------------

// iniValue is the last `key = value` line in an npm-style config file.
func iniValue(path, key string) string {
	text, _ := readSmall(path)
	pattern := matchRe(`\s*`+quoteMeta(key)+`\s*=\s*(.*?)\s*$`, "")
	value := ""
	for _, line := range splitlines(text) {
		if m := pattern.find(line); m != nil {
			value = stripQuotes(m.group(1))
		}
	}
	return value
}

func npmCheck() check {
	path := join(home(), ".npmrc")
	if named := os.Getenv("NPM_CONFIG_USERCONFIG"); named != "" {
		path = expandUser(pathStr(named))
	}
	value := os.Getenv("NPM_CONFIG_IGNORE_SCRIPTS")
	if value == "" {
		var ok bool
		if value, ok = os.LookupEnv("npm_config_ignore_scripts"); !ok {
			value = iniValue(path, "ignore-scripts")
		}
	}
	status := statusMissing
	if value == "true" {
		status = statusOK
	}
	return check{
		setting: "ignore-scripts=true",
		status:  status,
		current: cmp.Or(value, "not set"),
		blocks: "preinstall, install and postinstall scripts in a project and its dependencies. " +
			"A project's own .npmrc can turn them back on; a dontrun scan warns about that",
		breaks: "packages that build on install, such as esbuild and sharp, need npm rebuild",
		fix:    "add ignore-scripts=true to " + path,
		file:   path,
	}
}

var (
	yarnScripts = newRe(`^enableScripts\s*:\s*(\S+)\s*$`, "m")
	yarnClassic = newRe(`^\s*"?ignore-scripts"?\s+"?(\w+)"?\s*$`, "m")
)

func yarnCheck() check {
	berry, classic := join(home(), ".yarnrc.yml"), join(home(), ".yarnrc")
	value, file, status := "not set", berry, statusMissing
	text, _ := readSmall(berry)
	if m := lastMatch(yarnScripts, text); m != nil {
		value = "enableScripts: " + m.group(1)
		if stripQuotes(m.group(1)) == "false" {
			status = statusOK
		}
	}
	if status != statusOK && isFile(classic) {
		data, _ := os.ReadFile(classic)
		if m := lastMatch(yarnClassic, decode(data)); m != nil {
			value, file = "ignore-scripts "+m.group(1), classic
			if m.group(1) == "true" {
				status = statusOK
			}
		}
	}
	return check{
		setting: "enableScripts: false (Yarn 2+) or ignore-scripts true (Yarn 1)",
		status:  status,
		current: value,
		blocks: "install scripts in a project and its dependencies. A project's own .yarnrc.yml " +
			"can turn them back on; a dontrun scan warns about that",
		breaks: "packages that build on install need yarn rebuild",
		fix:    "add enableScripts: false to " + berry + ", or ignore-scripts true to " + classic,
		file:   file,
	}
}

// Output ---------------------------------------------------------------------

const closing = "These settings don't stop code that runs when you build or start a project, " +
	"such as an infected postcss.config.mjs. Scan a project with dontrun before you run it."

func statusCounts(areas []area) map[string]int {
	counts := map[string]int{}
	for _, a := range areas {
		for _, c := range a.checks {
			counts[c.status]++
		}
	}
	return counts
}

func hardenExitCode(areas []area) int {
	counts := statusCounts(areas)
	if counts[statusRisky]+counts[statusUnreadable]+counts[statusMissing] > 0 {
		return 1
	}
	return 0
}

func hardenText(areas []area, color bool) string {
	paint := func(status string) string {
		label := fmt.Sprintf("%-10s", status)
		if !color {
			return label
		}
		code := "\x1b[1;31m"
		switch status {
		case statusOK:
			code = "\x1b[32m"
		case statusMissing:
			code = "\x1b[33m"
		}
		return code + label + "\x1b[0m"
	}
	var parts []string
	counts := statusCounts(areas)
	for _, status := range []string{statusRisky, statusUnreadable, statusMissing, statusOK} {
		if counts[status] > 0 || status == statusOK {
			parts = append(parts, fmt.Sprintf("%d %s", counts[status], status))
		}
	}
	lines := []string{"Your settings: " + strings.Join(parts, ", ") + ".", ""}
	for _, a := range areas {
		if !a.installed {
			lines = append(lines, a.name+": not installed")
			continue
		}
		lines = append(lines, a.name)
		for _, c := range a.checks {
			lines = append(lines, "  "+paint(c.status)+" "+c.setting)
			if c.status == statusOK {
				continue
			}
			pad := strings.Repeat(" ", 13)
			lines = append(lines, pad+"now: "+safe(c.current), pad+"blocks: "+c.blocks,
				pad+"breaks: "+c.breaks, pad+"fix: "+safe(c.fix))
		}
	}
	return strings.Join(append(lines, "", closing), "\n")
}

func hardenJSON(areas []area) string {
	listed := []any{}
	for _, a := range areas {
		rows := []any{}
		for _, c := range a.checks {
			rows = append(rows, object("setting", c.setting, "status", c.status, "current", c.current,
				"blocks", c.blocks, "breaks", c.breaks, "fix", c.fix, "file", c.file))
		}
		listed = append(listed, object("area", a.name, "installed", a.installed, "checks", rows))
	}
	return dumps(object("tool", "dontrun", "command", "harden", "version", Version, "areas", listed))
}
