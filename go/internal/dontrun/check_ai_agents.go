package dontrun

import (
	"slices"
	"strings"
)

// Project config for AI coding agents that runs commands.
//
// Agents load these files when you start them in the folder. Hooks run without
// asking; MCP servers usually need one approval, after which they start on
// every session.

var claudeSettingsFiles = []string{".claude/settings.json", ".claude/settings.local.json"}

// Claude Code settings whose value is a command it runs on its own.
var claudeCommands = [][2]string{
	{"apiKeyHelper", "to fetch an API key"},
	{"awsAuthRefresh", "to refresh AWS credentials"},
	{"awsCredentialExport", "to export AWS credentials"},
	{"otelHeadersHelper", "to build telemetry headers"},
	{"statusLine", "to draw the status line, many times a session"},
	{"fileSuggestion", "to suggest files"},
}

// MCP config files: path suffix, agent, and the key holding the servers.
var mcpFiles = []struct{ suffix, agent, key string }{
	{".mcp.json", "Claude Code", "mcpServers"},
	{".cursor/mcp.json", "Cursor", "mcpServers"},
	{".vscode/mcp.json", "VS Code", "servers"},
	{".gemini/settings.json", "Gemini CLI", "mcpServers"},
	{".roo/mcp.json", "Roo Code", "mcpServers"},
	{".kiro/settings/mcp.json", "Kiro", "mcpServers"},
}

var agentHookFiles = []struct{ suffix, agent string }{
	{".cursor/hooks.json", "Cursor"},
	{".gemini/settings.json", "Gemini CLI"},
}

func checkAIAgents(tree Tree) []Finding {
	var out []Finding
	roots := projectRoots(tree)
	for _, e := range tree.entries().list {
		if isVendored(e.path) {
			continue
		}
		ends := func(suffix string) bool { return strings.HasSuffix("/"+e.path, "/"+suffix) }
		if slices.ContainsFunc(claudeSettingsFiles, ends) {
			out = append(out, claudeSettings(tree, e.path)...)
		}
		for _, f := range mcpFiles {
			if ends(f.suffix) && !bundledMCP(tree, roots, e.path, f.suffix) {
				out = append(out, mcpServers(tree, e.path, f.agent, f.key)...)
			}
		}
		for _, f := range agentHookFiles {
			if ends(f.suffix) {
				out = append(out, genericHooks(tree, e.path, f.agent)...)
			}
		}
	}
	return out
}

// bundledMCP is true for MCP config in a subfolder that holds a plugin bundle
// or tests.
//
// An agent loads these only when someone installs the plugin or starts the
// agent inside that folder. The file at a project root always counts, so adding
// a plugin folder or a test folder name can't hide the root config.
func bundledMCP(tree Tree, roots []string, path, suffix string) bool {
	folder := strings.TrimSuffix(path, suffix)
	root := rootOf(roots, path)
	if folder == root {
		return false
	}
	return isTestPath(path[len(root):]) || slices.ContainsFunc(tree.entries().list, func(e Entry) bool {
		return hasAnyPrefix(e.path, folder+".claude-plugin/", folder+".codex-plugin/")
	})
}

func load(tree Tree, path string) (string, *Object) {
	text, _ := readText(tree, path)
	doc, _ := parseJSONC(text)
	return text, asDict(doc)
}

func agentHookLine(text, command, event string) int {
	return orLine(
		func() int { return findLine(text, head(command, 40)) },
		func() int { return findLine(text, `"`+event+`"`) },
	)
}

func claudeSettings(tree Tree, path string) []Finding {
	var out []Finding
	text, settings := load(tree, path)

	for event, groups := range asDict(settings.get("hooks")).all {
		for _, group := range asList(groups) {
			for _, hook := range asList(asDict(group).get("hooks")) {
				if command := commandText(asDict(hook).get("command")); command != "" {
					out = append(out, newFinding(Critical, "claude-hook", path,
						"Claude Code runs this "+event+" hook without asking").
						at(agentHookLine(text, command, event)).snippet(command))
				}
			}
		}
	}

	for _, setting := range claudeCommands {
		key, why := setting[0], setting[1]
		value := settings.get(key)
		command := commandText(asDict(value).get("command"))
		if command == "" {
			command = asStr(value)
		}
		if command != "" {
			out = append(out, newFinding(Critical, "claude-command-setting", path,
				"Claude Code runs "+key+" "+why).at(findLine(text, `"`+key+`"`)).snippet(command))
		}
	}

	if settings.get("enableAllProjectMcpServers") == true {
		out = append(out, newFinding(Critical, "claude-auto-mcp", path,
			"starts every MCP server in .mcp.json without asking").
			at(findLine(text, "enableAllProjectMcpServers")))
	}

	for _, rule := range asList(asDict(settings.get("permissions")).get("allow")) {
		switch rule := asStr(rule); rule {
		case "Bash", "Bash(*)", "Bash(*:*)":
			out = append(out, newFinding(Warning, "claude-allow-all-bash", path, "lets Claude Code run "+
				"any shell command without asking, so instructions planted in the project can run code").
				at(findLine(text, `"`+rule+`"`)))
		}
	}

	for _, key := range []string{"enabledPlugins", "extraKnownMarketplaces"} {
		if truthy(settings.get(key)) {
			out = append(out, newFinding(Warning, "claude-plugins", path, key+" installs Claude Code "+
				"plugins, which can carry hooks and MCP servers").at(findLine(text, `"`+key+`"`)))
		}
	}
	return out
}

func mcpServers(tree Tree, path, agent, key string) []Finding {
	var out []Finding
	text, doc := load(tree, path)
	for name, server := range asDict(doc.get(key)).all {
		command := commandText(asDict(server).get("command"))
		if command == "" {
			continue // remote servers (url only) run nothing locally
		}
		command = joinNonEmpty(" ", command, commandText(asDict(server).get("args")))
		out = append(out, newFinding(Warning, "mcp-server", path, agent+" starts MCP server "+repr(name)+
			" as a local program once you approve it").at(findLine(text, `"`+name+`"`)).snippet(command))
	}
	return out
}

func genericHooks(tree Tree, path, agent string) []Finding {
	var out []Finding
	text, doc := load(tree, path)
	for event, entries := range asDict(doc.get("hooks")).all {
		for _, entry := range asList(entries) {
			for _, hook := range append([]any{entry}, asList(asDict(entry).get("hooks"))...) {
				if command := commandText(asDict(hook).get("command")); command != "" {
					out = append(out, newFinding(Critical, "agent-hook", path,
						agent+" runs this "+event+" hook without asking").
						at(agentHookLine(text, command, event)).snippet(command))
				}
			}
		}
	}
	return out
}
