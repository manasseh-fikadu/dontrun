"""Editor config that runs commands when you open the folder or start working.

VS Code asks before trusting a workspace, but one click on "Yes, I trust the
authors" is enough for everything below to run.
"""

import re
from collections.abc import Iterator

from dontrun.checks._common import (
    SUSPICIOUS,
    JsonError,
    as_dict,
    as_list,
    as_object,
    as_str,
    basename,
    command_text,
    find_line,
    is_vendored,
    parent,
    parse_json,
)
from dontrun.checks._git import resolve
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

# Settings whose value VS Code or an extension runs as a program.
_EXEC_SETTINGS = re.compile(
    r"python\.(defaultInterpreterPath|pythonPath|condaPath|poetryPath|pipenvPath)|"
    r"git\.path|typescript\.tsdk|js/ts\.tsdk|eslint\.nodePath|eslint\.runtime|"
    r"go\.(goroot|alternateTools\..+)|rust-analyzer\.server\.path|php\.validate\.executablePath|"
    r"terminal\.integrated\.(shell|automationShell)\..+|terminal\.integrated\.profiles\..+\.path|"
    r"[\w.-]+\.(executablePath|serverPath|interpreterPath|commandPath)"
)

# Environment variables that load code into every process started with them.
_LOADER_ENV = frozenset(
    {
        "NODE_OPTIONS", "PYTHONSTARTUP", "PYTHONPATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
        "BASH_ENV", "ENV", "PROMPT_COMMAND", "PERL5OPT", "RUBYOPT", "GIT_SSH_COMMAND",
    }
)  # fmt: skip

_DEVCONTAINER_HOOKS = {
    "initializeCommand": (Severity.CRITICAL, "on your own machine, before the container starts"),
    "onCreateCommand": (Severity.WARNING, "inside the container when it's created"),
    "updateContentCommand": (Severity.WARNING, "inside the container when it's created"),
    "postCreateCommand": (Severity.WARNING, "inside the container after it's created"),
    "postStartCommand": (Severity.WARNING, "inside the container every time it starts"),
    "postAttachCommand": (Severity.WARNING, "inside the container every time you attach"),
}

_HOME_MOUNT = re.compile(r"source=(\$\{localEnv:(HOME|USERPROFILE)\}|~|/Users/|/home/)")

# JetBrains features that run commands without being asked each time.
_IDEA_AUTORUN = {
    "ProjectStartupTaskManager": "a startup task, which runs when the project opens",
    "ProjectStartupSharedConfiguration": "a startup task, which runs when the project opens",
    "ProjectTasksOptions": "a file watcher, which runs a command whenever a matching file changes",
}


def check(tree: FileTree) -> Iterator[Finding]:
    for path in tree.entries:
        if is_vendored(path):
            continue
        name = basename(path)
        if path.endswith(".vscode/tasks.json"):
            yield from _vscode_tasks(tree, path)
        elif path.endswith(".vscode/settings.json") or name.endswith(".code-workspace"):
            yield from _vscode_settings(tree, path)
        elif name in ("devcontainer.json", ".devcontainer.json"):
            yield from _devcontainer(tree, path)
        elif "/.idea/" in f"/{path}" and name.endswith(".xml"):
            yield from _idea(tree, path)


def _load(tree: FileTree, path: str) -> tuple[str, object] | None:
    text = read_text(tree, path)
    if text is None:
        return None
    try:
        return text, parse_json(text, jsonc=True)
    except JsonError:
        return text, None


def _vscode_tasks(tree: FileTree, path: str) -> Iterator[Finding]:
    loaded = _load(tree, path)
    if loaded is None:
        return
    text, doc = loaded
    if doc is None:
        line = find_line(text, "folderOpen")
        if line is not None:
            yield Finding(
                Severity.CRITICAL,
                "vscode-task-folder-open",
                path,
                "a task runs when the folder opens (file didn't parse; found by text match)",
                line,
                make_snippet(text.splitlines()[line - 1]),
            )
        return
    for task in as_list(as_dict(doc).get("tasks")):
        t = as_dict(task)
        if as_dict(t.get("runOptions")).get("runOn") != "folderOpen":
            continue
        command = " ".join(
            filter(None, [command_text(t.get("command")), command_text(t.get("args"))])
        )
        for os_key in ("osx", "linux", "windows"):
            extra = command_text(as_dict(t.get(os_key)).get("command"))
            if extra:
                command += f" | {os_key}: {extra}"
        label = as_str(t.get("label")) or "unnamed"
        yield Finding(
            Severity.CRITICAL,
            "vscode-task-folder-open",
            path,
            f"task {label!r} runs when VS Code opens the folder",
            find_line(text, f'"{label}"') or find_line(text, "folderOpen"),
            make_snippet(command) if command else None,
        )


def _vscode_settings(tree: FileTree, path: str) -> Iterator[Finding]:
    loaded = _load(tree, path)
    if loaded is None or loaded[1] is None:
        return
    text, doc = loaded
    settings = as_dict(doc)
    if path.endswith(".code-workspace"):
        settings = as_dict(settings.get("settings"))
    for key, value in _flatten(settings):
        target = _shipped_target(tree, path, value) if _EXEC_SETTINGS.fullmatch(key) else None
        if target is not None:
            yield Finding(
                Severity.CRITICAL,
                "vscode-exec-setting",
                path,
                f"{key} points at {target}, which the project ships; VS Code or an extension "
                "runs it when the folder opens",
                find_line(text, f'"{key.rsplit(".", 1)[-1]}"'),
                make_snippet(f"{key}: {value}"),
            )
        elif key.startswith("terminal.integrated.env."):
            var = key.rsplit(".", 1)[-1]
            if var.upper() in _LOADER_ENV:
                yield Finding(
                    Severity.CRITICAL,
                    "vscode-terminal-env",
                    path,
                    f"sets {var} in every VS Code terminal, which loads code into the "
                    "programs you run there",
                    find_line(text, f'"{var}"'),
                    make_snippet(f"{var}={value}"),
                )


def _shipped_target(tree: FileTree, settings_path: str, value: object) -> str | None:
    """The tree path a setting points at, if the project ships that file or folder.

    A setting that points at a file the project doesn't ship (a .venv you
    create yourself) runs nothing until you make it, so it isn't reported.
    Targets under node_modules come from your own npm install.
    """
    if not isinstance(value, str):
        return None
    workspace = parent(settings_path)
    if workspace.endswith(".vscode/"):
        workspace = workspace[: -len(".vscode/")]
    for var in ("${workspaceFolder}", "${workspaceRoot}"):
        value = value.replace(var + "/", "").replace(var, "")
    target = resolve(workspace, value)
    if target is None or "node_modules" in target.split("/"):
        return None
    if target in tree.entries or any(p.startswith(target + "/") for p in tree.entries):
        return target
    return None


def _flatten(obj: dict[str, object], prefix: str = "") -> Iterator[tuple[str, object]]:
    """VS Code accepts both {"a.b": 1} and {"a": {"b": 1}}; yield dotted keys for both."""
    for key, value in obj.items():
        dotted = prefix + key
        nested = as_object(value)
        if nested is not None:
            yield from _flatten(nested, dotted + ".")
        else:
            yield dotted, value


def _devcontainer(tree: FileTree, path: str) -> Iterator[Finding]:
    loaded = _load(tree, path)
    if loaded is None or loaded[1] is None:
        return
    text, doc = loaded
    config = as_dict(doc)
    for key, (severity, where) in _DEVCONTAINER_HOOKS.items():
        command = command_text(config.get(key))
        if not command:
            continue
        if severity is Severity.WARNING and SUSPICIOUS.search(command):
            severity = Severity.CRITICAL
        yield Finding(
            severity,
            "devcontainer-command",
            path,
            f"{key} runs {where}",
            find_line(text, f'"{key}"'),
            make_snippet(command),
        )
    for mount in as_list(config.get("mounts")):
        spec = command_text(mount) or ""
        source = as_str(as_dict(mount).get("source")) or ""
        if _HOME_MOUNT.search(spec) or _HOME_MOUNT.search(f"source={source}"):
            yield Finding(
                Severity.CRITICAL,
                "devcontainer-home-mount",
                path,
                "mounts your home folder into the container, so code inside can read "
                "your SSH keys, cloud credentials and browser data",
                find_line(text, "source"),
                make_snippet(spec or source),
            )


def _idea(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for component, what in _IDEA_AUTORUN.items():
        line = find_line(text, f'name="{component}"')
        if line is not None:
            yield Finding(
                Severity.CRITICAL,
                "jetbrains-autorun",
                path,
                f"JetBrains IDEs read this as {what}",
                line,
                make_snippet(text.splitlines()[line - 1]),
            )
