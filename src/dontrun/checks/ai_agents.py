"""Project config for AI coding agents that runs commands.

Agents load these files when you start them in the folder. Hooks run without
asking; MCP servers usually need one approval, after which they start on
every session.
"""

from collections.abc import Iterator

from dontrun.checks._common import (
    JsonError,
    as_dict,
    as_list,
    as_str,
    command_text,
    find_line,
    is_test_path,
    is_vendored,
    parse_json,
)
from dontrun.checks._reach import project_roots, root_of
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

_CLAUDE_SETTINGS = (".claude/settings.json", ".claude/settings.local.json")

# Claude Code settings whose value is a command it runs on its own.
_CLAUDE_COMMANDS = {
    "apiKeyHelper": "to fetch an API key",
    "awsAuthRefresh": "to refresh AWS credentials",
    "awsCredentialExport": "to export AWS credentials",
    "otelHeadersHelper": "to build telemetry headers",
    "statusLine": "to draw the status line, many times a session",
    "fileSuggestion": "to suggest files",
}

# MCP config files: path suffix -> (agent, key holding the servers).
_MCP_FILES = {
    ".mcp.json": ("Claude Code", "mcpServers"),
    ".cursor/mcp.json": ("Cursor", "mcpServers"),
    ".vscode/mcp.json": ("VS Code", "servers"),
    ".gemini/settings.json": ("Gemini CLI", "mcpServers"),
    ".roo/mcp.json": ("Roo Code", "mcpServers"),
    ".kiro/settings/mcp.json": ("Kiro", "mcpServers"),
}

# Hook files: path suffix -> agent.
_HOOK_FILES = {
    ".cursor/hooks.json": "Cursor",
    ".gemini/settings.json": "Gemini CLI",
}


def check(tree: FileTree) -> Iterator[Finding]:
    roots = project_roots(tree)
    for path in tree.entries:
        if is_vendored(path):
            continue
        anchored = "/" + path
        if anchored.endswith(tuple("/" + s for s in _CLAUDE_SETTINGS)):
            yield from _claude_settings(tree, path)
        for suffix, (agent, key) in _MCP_FILES.items():
            if anchored.endswith("/" + suffix) and not _bundled_mcp(tree, roots, path, suffix):
                yield from _mcp(tree, path, agent, key)
        for suffix, agent in _HOOK_FILES.items():
            if anchored.endswith("/" + suffix):
                yield from _generic_hooks(tree, path, agent)


_PLUGIN_DIRS = (".claude-plugin/", ".codex-plugin/")


def _bundled_mcp(tree: FileTree, roots: frozenset[str], path: str, suffix: str) -> bool:
    """True for MCP config in a subfolder that holds a plugin bundle or tests.

    An agent loads these only when someone installs the plugin or starts the
    agent inside that folder. The file at a project root always counts, so
    adding a plugin folder or a test folder name can't hide the root config.
    """
    folder = path[: -len(suffix)]
    root = root_of(roots, path)
    if folder == root:
        return False
    if is_test_path(path[len(root) :]):
        return True
    return any(p.startswith(folder + d) for p in tree.entries for d in _PLUGIN_DIRS)


def _load(tree: FileTree, path: str) -> tuple[str, dict[str, object]] | None:
    text = read_text(tree, path)
    if text is None:
        return None
    try:
        return text, as_dict(parse_json(text, jsonc=True))
    except JsonError:
        return None


def _claude_settings(tree: FileTree, path: str) -> Iterator[Finding]:
    loaded = _load(tree, path)
    if loaded is None:
        return
    text, settings = loaded

    for event, groups in as_dict(settings.get("hooks")).items():
        for group in as_list(groups):
            for hook in as_list(as_dict(group).get("hooks")):
                command = command_text(as_dict(hook).get("command"))
                if not command:
                    continue
                yield Finding(
                    Severity.CRITICAL,
                    "claude-hook",
                    path,
                    f"Claude Code runs this {event} hook without asking",
                    find_line(text, command[:40]) or find_line(text, f'"{event}"'),
                    make_snippet(command),
                )

    for key, why in _CLAUDE_COMMANDS.items():
        value = settings.get(key)
        command = command_text(as_dict(value).get("command")) or as_str(value)
        if command:
            yield Finding(
                Severity.CRITICAL,
                "claude-command-setting",
                path,
                f"Claude Code runs {key} {why}",
                find_line(text, f'"{key}"'),
                make_snippet(command),
            )

    if settings.get("enableAllProjectMcpServers") is True:
        yield Finding(
            Severity.CRITICAL,
            "claude-auto-mcp",
            path,
            "starts every MCP server in .mcp.json without asking",
            find_line(text, "enableAllProjectMcpServers"),
        )

    for rule in as_list(as_dict(settings.get("permissions")).get("allow")):
        if rule in ("Bash", "Bash(*)", "Bash(*:*)"):
            yield Finding(
                Severity.WARNING,
                "claude-allow-all-bash",
                path,
                "lets Claude Code run any shell command without asking, so instructions "
                "planted in the project can run code",
                find_line(text, f'"{rule}"'),
            )

    for key in ("enabledPlugins", "extraKnownMarketplaces"):
        if settings.get(key):
            yield Finding(
                Severity.WARNING,
                "claude-plugins",
                path,
                f"{key} installs Claude Code plugins, which can carry hooks and MCP servers",
                find_line(text, f'"{key}"'),
            )


def _mcp(tree: FileTree, path: str, agent: str, key: str) -> Iterator[Finding]:
    loaded = _load(tree, path)
    if loaded is None:
        return
    text, config = loaded
    for name, server in as_dict(config.get(key)).items():
        s = as_dict(server)
        command = command_text(s.get("command"))
        if not command:
            continue  # remote servers (url only) run nothing locally
        args = command_text(s.get("args"))
        full = f"{command} {args}" if args else command
        yield Finding(
            Severity.WARNING,
            "mcp-server",
            path,
            f"{agent} starts MCP server {name!r} as a local program once you approve it",
            find_line(text, f'"{name}"'),
            make_snippet(full),
        )


def _generic_hooks(tree: FileTree, path: str, agent: str) -> Iterator[Finding]:
    loaded = _load(tree, path)
    if loaded is None:
        return
    text, config = loaded
    for event, entries in as_dict(config.get("hooks")).items():
        for entry in as_list(entries):
            e = as_dict(entry)
            commands = [command_text(e.get("command"))]
            commands += [command_text(as_dict(h).get("command")) for h in as_list(e.get("hooks"))]
            for command in filter(None, commands):
                yield Finding(
                    Severity.CRITICAL,
                    "agent-hook",
                    path,
                    f"{agent} runs this {event} hook without asking",
                    find_line(text, command[:40]) or find_line(text, f'"{event}"'),
                    make_snippet(command),
                )
