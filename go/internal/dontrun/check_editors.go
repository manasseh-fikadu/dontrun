package dontrun

import (
	"slices"
	"strings"
)

// Editor config that runs commands when you open the folder or start working.
//
// VS Code asks before trusting a workspace, but one click on "Yes, I trust the
// authors" is enough for everything below to run.

// Settings whose value VS Code or an extension runs as a program.
var execSettings = fullRe(
	`python\.(defaultInterpreterPath|pythonPath|condaPath|poetryPath|pipenvPath)|`+
		`git\.path|typescript\.tsdk|js/ts\.tsdk|eslint\.nodePath|eslint\.runtime|`+
		`go\.(goroot|alternateTools\..+)|rust-analyzer\.server\.path|php\.validate\.executablePath|`+
		`terminal\.integrated\.(shell|automationShell)\..+|terminal\.integrated\.profiles\..+\.path|`+
		`[\w.-]+\.(executablePath|serverPath|interpreterPath|commandPath)`, "")

// Environment variables that load code into every process started with them.
var loaderEnv = []string{
	"NODE_OPTIONS", "PYTHONSTARTUP", "PYTHONPATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
	"BASH_ENV", "ENV", "PROMPT_COMMAND", "PERL5OPT", "RUBYOPT", "GIT_SSH_COMMAND",
}

var devcontainerHooks = []struct {
	key      string
	severity Severity
	place    string
}{
	{"initializeCommand", Critical, "on your own machine, before the container starts"},
	{"onCreateCommand", Warning, "inside the container when it's created"},
	{"updateContentCommand", Warning, "inside the container when it's created"},
	{"postCreateCommand", Warning, "inside the container after it's created"},
	{"postStartCommand", Warning, "inside the container every time it starts"},
	{"postAttachCommand", Warning, "inside the container every time you attach"},
}

var homeMount = newRe(`source=(\$\{localEnv:(HOME|USERPROFILE)\}|~|/Users/|/home/)`, "")

// JetBrains features that run commands without being asked each time.
var ideaAutorun = [][2]string{
	{"ProjectStartupTaskManager", "a startup task, which runs when the project opens"},
	{"ProjectStartupSharedConfiguration", "a startup task, which runs when the project opens"},
	{"ProjectTasksOptions", "a file watcher, which runs a command whenever a matching file changes"},
}

func checkEditors(tree Tree) []Finding {
	var out []Finding
	for _, e := range tree.entries().list {
		if isVendored(e.path) {
			continue
		}
		name := basename(e.path)
		var check func(Tree, string, string) []Finding
		switch {
		case strings.HasSuffix(e.path, ".vscode/tasks.json"):
			check = vscodeTasks
		case strings.HasSuffix(e.path, ".vscode/settings.json"), strings.HasSuffix(name, ".code-workspace"):
			check = vscodeSettings
		case name == "devcontainer.json", name == ".devcontainer.json":
			check = devcontainer
		case strings.Contains("/"+e.path, "/.idea/") && strings.HasSuffix(name, ".xml"):
			check = idea
		default:
			continue
		}
		if text, ok := readText(tree, e.path); ok {
			out = append(out, check(tree, e.path, text)...)
		}
	}
	return out
}

func vscodeTasks(_ Tree, path, text string) []Finding {
	const rule = "vscode-task-folder-open"
	doc, _ := parseJSONC(text)
	if doc == nil {
		line := findLine(text, "folderOpen")
		if line == 0 {
			return nil
		}
		return []Finding{newFinding(Critical, rule, path, "a task runs when the folder opens (file "+
			"didn't parse; found by text match)").at(line).snippet(splitlines(text)[line-1])}
	}
	var tasks []*Object
	byLabel := map[string]*Object{}
	for _, item := range asList(asDict(doc).get("tasks")) {
		task := asDict(item)
		tasks = append(tasks, task)
		if label := asStr(task.get("label")); label != "" {
			byLabel[label] = task
		}
	}
	var out []Finding
	for _, task := range tasks {
		if asStr(asDict(task.get("runOptions")).get("runOn")) != "folderOpen" {
			continue
		}
		label := asStr(task.get("label"))
		if label == "" {
			label = "unnamed"
		}
		// A task with no command of its own runs the tasks it depends on.
		runs, runsLabel := task, label
		message := "task " + repr(label) + " runs when VS Code opens the folder"
		if len(taskCommands(task)) == 0 {
			if dep := firstDependency(task, byLabel); dep != nil {
				runs, runsLabel = dep, asStr(dep.get("label"))
				message += ", and runs task " + repr(runsLabel) + " first"
			}
		}
		command := joinNonEmpty(" ", commandText(runs.get("command")), commandText(runs.get("args")))
		for _, system := range []string{"osx", "linux", "windows"} {
			if extra := commandText(asDict(runs.get(system)).get("command")); extra != "" {
				command += " | " + system + ": " + extra
			}
		}
		f := newFinding(Critical, rule, path, message).at(orLine(
			func() int { return commandLine(text, runs, runsLabel) },
			func() int { return findLine(text, `"`+label+`"`) },
			func() int { return findLine(text, "folderOpen") },
		))
		if command != "" {
			f = f.snippet(command)
		}
		out = append(out, f)
	}
	return out
}

func joinNonEmpty(sep string, parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(p string) bool { return p == "" }), sep)
}

type taskCommand struct {
	command string
	args    []string
}

// taskCommands are the task's command and its osx, linux and windows commands,
// each with its args.
func taskCommands(task *Object) []taskCommand {
	parts := []*Object{task}
	for _, system := range []string{"osx", "linux", "windows"} {
		parts = append(parts, asDict(task.get(system)))
	}
	var found []taskCommand
	for _, part := range parts {
		command := asStr(part.get("command"))
		if command == "" {
			continue
		}
		var args []string
		for _, arg := range asList(part.get("args")) {
			if s, ok := arg.(string); ok {
				args = append(args, s)
			}
		}
		found = append(found, taskCommand{command, args})
	}
	return found
}

func firstDependency(task *Object, byLabel map[string]*Object) *Object {
	depends := task.get("dependsOn")
	names := asList(depends)
	if name, ok := depends.(string); ok {
		names = []any{name}
	}
	for _, name := range names {
		if dep := byLabel[asStr(name)]; dep != nil && len(taskCommands(dep)) > 0 {
			return dep
		}
	}
	return nil
}

// commandLine is the line of the task's command that comes first in the file.
//
// When that command is a bare program such as node or powershell and one of its
// args looks like a payload, the line of that arg instead. The search starts at
// the task's label line, so the same command in an earlier task isn't picked,
// and falls back to the whole file.
func commandLine(text string, task *Object, label string) int {
	const key = `"command"`
	start := max(findLine(text, `"`+label+`"`), 1)
	lines := splitlines(text)
	commands := taskCommands(task)
	if len(commands) == 0 {
		return 0
	}
	first, args := 0, []string(nil)
	for _, c := range commands {
		line := orLine(
			func() int { return valueLine(lines, c.command, start, key) },
			func() int { return valueLine(lines, c.command, 1, key) },
		)
		if line > 0 && (first == 0 || line < first || line == first && slices.Compare(c.args, args) < 0) {
			first, args = line, c.args
		}
	}
	if first == 0 {
		return findLineFrom(text, key, start)
	}
	if i := slices.IndexFunc(args, suspicious); i >= 0 {
		if line := valueLine(lines, args[i], first, ""); line > 0 {
			return line
		}
	}
	return first
}

// valueLine is the first line at or after start that holds the JSON string value.
func valueLine(lines []string, value string, start int, key string) int {
	needle := head(quoteJSON(value, false), 40)
	for i := start - 1; i < len(lines); i++ {
		if strings.Contains(lines[i], needle) && strings.Contains(lines[i], key) {
			return i + 1
		}
	}
	return 0
}

func vscodeSettings(tree Tree, path, text string) []Finding {
	doc, _ := parseJSONC(text)
	settings := asDict(doc)
	if strings.HasSuffix(path, ".code-workspace") {
		settings = asDict(settings.get("settings"))
	}
	var out []Finding
	flatten(settings, "", func(key string, value any) {
		last := key[strings.LastIndexByte(key, '.')+1:]
		target := ""
		if execSettings.matches(key) {
			target = shippedTarget(tree, path, value)
		}
		line := func() int { return findLine(text, `"`+last+`"`) }
		if target != "" {
			out = append(out, newFinding(Critical, "vscode-exec-setting", path, key+" points at "+target+
				", which the project ships; VS Code or an extension runs it when the folder opens").
				at(line()).snippet(key+": "+pyStr(value)))
		} else if strings.HasPrefix(key, "terminal.integrated.env.") &&
			slices.Contains(loaderEnv, strings.ToUpper(last)) {
			out = append(out, newFinding(Critical, "vscode-terminal-env", path, "sets "+last+" in every "+
				"VS Code terminal, which loads code into the programs you run there").
				at(line()).snippet(last+"="+pyStr(value)))
		}
	})
	return out
}

// shippedTarget is the tree path a setting points at, if the project ships that
// file or folder.
//
// A setting that points at a file the project doesn't ship (a .venv you create
// yourself) runs nothing until you make it, so it isn't reported. Targets under
// node_modules come from your own npm install.
func shippedTarget(tree Tree, settingsPath string, setting any) string {
	value, ok := setting.(string)
	if !ok {
		return ""
	}
	for _, name := range []string{"${workspaceFolder}", "${workspaceRoot}"} {
		value = strings.ReplaceAll(strings.ReplaceAll(value, name+"/", ""), name, "")
	}
	target := resolve(strings.TrimSuffix(parent(settingsPath), ".vscode/"), value)
	if target == "" || slices.Contains(strings.Split(target, "/"), "node_modules") {
		return ""
	}
	isInside := func(e Entry) bool { return strings.HasPrefix(e.path, target+"/") }
	if tree.entries().has(target) || slices.ContainsFunc(tree.entries().list, isInside) {
		return target
	}
	return ""
}

// flatten lists dotted keys. VS Code accepts both {"a.b": 1} and {"a": {"b": 1}}.
func flatten(obj *Object, prefix string, yield func(string, any)) {
	for key, value := range obj.all {
		if nested, ok := value.(*Object); ok {
			flatten(nested, prefix+key+".", yield)
		} else {
			yield(prefix+key, value)
		}
	}
}

func devcontainer(_ Tree, path, text string) []Finding {
	doc, _ := parseJSONC(text)
	config := asDict(doc)
	var out []Finding
	for _, hook := range devcontainerHooks {
		command := commandText(config.get(hook.key))
		if command == "" {
			continue
		}
		severity := hook.severity
		if suspicious(command) {
			severity = Critical
		}
		out = append(out, newFinding(severity, "devcontainer-command", path, hook.key+" runs "+hook.place).
			at(findLine(text, `"`+hook.key+`"`)).snippet(command))
	}
	for _, mount := range asList(config.get("mounts")) {
		spec := commandText(mount)
		source := asStr(asDict(mount).get("source"))
		if homeMount.matches(spec) || homeMount.matches("source="+source) {
			if spec == "" {
				spec = source
			}
			out = append(out, newFinding(Critical, "devcontainer-home-mount", path, "mounts your home "+
				"folder into the container, so code inside can read your SSH keys, cloud credentials and "+
				"browser data").at(findLine(text, "source")).snippet(spec))
		}
	}
	return out
}

func idea(_ Tree, path, text string) []Finding {
	var out []Finding
	for _, feature := range ideaAutorun {
		if line := findLine(text, `name="`+feature[0]+`"`); line > 0 {
			out = append(out, newFinding(Critical, "jetbrains-autorun", path,
				"JetBrains IDEs read this as "+feature[1]).at(line).snippet(splitlines(text)[line-1]))
		}
	}
	return out
}
