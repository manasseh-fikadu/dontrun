"""Keys in `.git/config` that make git run a command.

A repo's own config is trusted by git, so a key like `core.fsmonitor` runs its
value on `git status`. That is why dontrun never runs git on a scanned repo.
"""

import io
import re
from collections.abc import Iterator
from dataclasses import dataclass

from dulwich.config import ConfigFile

from dontrun.checks._git import git_dirs
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

# Config files git reads from inside the repo. config.worktree applies when
# extensions.worktreeConfig is on.
CONFIG_FILES = ("config", "config.worktree")


@dataclass(frozen=True, slots=True)
class Rule:
    pattern: re.Pattern[str]
    severity: Severity
    when: str


def _rule(pattern: str, when: str, severity: Severity = Severity.CRITICAL) -> Rule:
    return Rule(re.compile(pattern), severity, when)


# Names are section(.subsection).key with section and key lowercased, since git
# compares those case-insensitively. Subsections keep their case.
RULES: tuple[Rule, ...] = (
    _rule(
        r"core\.fsmonitor",
        "on git status and most other commands, and on cd if your shell prompt shows git status",
    ),
    _rule(r"core\.hookspath", "on every hook event, from the folder it names"),
    _rule(r"core\.pager", "on git log, diff and show"),
    _rule(r"pager\..+", "when the named git command pages its output"),
    _rule(r"core\.sshcommand", "on fetch, pull and push over SSH"),
    _rule(r"core\.gitproxy", "on fetch over the git:// protocol"),
    _rule(r"core\.askpass", "when git asks for a password"),
    _rule(r"core\.editor", "on git commit, tag and rebase -i"),
    _rule(r"sequence\.editor", "on git rebase -i"),
    _rule(r"credential(\..+)?\.helper", "on fetch, pull and push that need credentials"),
    _rule(
        r"filter\..+\.(smudge|clean|process)",
        "on checkout, add and status, for files that .gitattributes assigns to the filter",
    ),
    _rule(r"diff\.external", "on git diff"),
    _rule(
        r"diff\..+\.(textconv|command)",
        "on git diff and log -p, for files that .gitattributes assigns to it",
    ),
    _rule(r"merge\..+\.driver", "on merges, for files that .gitattributes assigns to it"),
    _rule(r"gpg(\..+)?\.program", "on signed commits and tags, and on git log --show-signature"),
    _rule(r"remote\..+\.(uploadpack|receivepack)", "on fetch and push to that remote"),
    _rule(r"interactive\.difffilter", "on git add -p"),
    _rule(r"(difftool|mergetool)\..+\.cmd", "on git difftool and mergetool", Severity.WARNING),
    _rule(
        r"browser\..+\.(cmd|path)|web\.browser", "on git help --web and instaweb", Severity.WARNING
    ),
    _rule(r"core\.worktree", "it moves the working tree somewhere else", Severity.WARNING),
)

_BOOLEAN = {"", "true", "false", "yes", "no", "on", "off", "1", "0"}

# A pager or editor set to one of these is odd in a repo's config but harmless.
_PLAIN_PROGRAMS = re.compile(r"(less|more|cat|vi|vim|nvim|nano|emacs|code --wait)( -[A-Za-z]+)*")

# Keys worth a look when dulwich can't parse the file.
_FALLBACK_KEYS = re.compile(
    r"^\s*(fsmonitor|hookspath|pager|sshcommand|gitproxy|askpass|editor|helper|smudge|clean|"
    r"process|external|textconv|command|driver|program|uploadpack|receivepack|path)\s*=",
    re.IGNORECASE,
)


def check(tree: FileTree) -> Iterator[Finding]:
    for git_dir in git_dirs(tree):
        for name in CONFIG_FILES:
            path = f"{git_dir}/{name}"
            if path in tree.entries:
                yield from _check_file(tree, path)


def _check_file(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    lines = text.splitlines()
    try:
        config = ConfigFile.from_file(io.BytesIO(text.encode("utf-8")))
    except Exception as err:  # dulwich raises ValueError and friends on bad syntax
        yield Finding(
            Severity.WARNING,
            "git-config-unparsable",
            path,
            f"dontrun can't parse this config ({err}); git would refuse it too. "
            "Lines that look like command settings follow.",
        )
        for number, line in enumerate(lines, start=1):
            if _FALLBACK_KEYS.match(line):
                yield Finding(
                    Severity.WARNING,
                    "git-config-suspicious-line",
                    path,
                    "line looks like a command setting",
                    number,
                    make_snippet(line),
                )
        return

    for section in config.sections():
        for raw_key, raw_value in config.items(section):
            name = _dotted(section, raw_key)
            value = raw_value.decode("utf-8", errors="replace")
            finding = _judge(name, value)
            if finding is None:
                continue
            severity, rule_id, message = finding
            line = _find_line(lines, raw_key.decode("utf-8", errors="replace"))
            yield Finding(
                severity,
                rule_id,
                path,
                message,
                line,
                make_snippet(f"{name} = {value}"),
            )


def _dotted(section: tuple[bytes, ...], key: bytes) -> str:
    parts = [section[0].decode("utf-8", errors="replace").lower()]
    parts += [s.decode("utf-8", errors="replace") for s in section[1:]]
    parts.append(key.decode("utf-8", errors="replace").lower())
    return ".".join(parts)


def _judge(name: str, value: str) -> tuple[Severity, str, str] | None:
    """Return (severity, rule_id, message) for a config key, or None if it's fine."""
    if name.startswith("alias."):
        if value.lstrip().startswith("!"):
            return (
                Severity.WARNING,
                "git-config-shell-alias",
                f"alias runs a shell command when you type git {name[6:]}",
            )
        return None

    if name == "include.path" or (name.startswith("includeif.") and name.endswith(".path")):
        return (
            Severity.WARNING,
            "git-config-include",
            "loads more config from another file; dontrun doesn't follow includes yet",
        )

    for rule in RULES:
        if not rule.pattern.fullmatch(name):
            continue
        if name == "core.fsmonitor" and value.strip().lower() in _BOOLEAN:
            return None  # true/false selects git's built-in daemon, not a command
        severity = rule.severity
        if name in ("core.pager", "core.editor", "sequence.editor") and _PLAIN_PROGRAMS.fullmatch(
            value.strip()
        ):
            severity = Severity.WARNING
        if name == "core.hookspath":
            if value.strip().rstrip("/") in (".husky", ".husky/_"):
                severity = Severity.WARNING
            return (
                severity,
                "git-config-command",
                "git runs hooks from the folder this names instead of .git/hooks",
            )
        return severity, "git-config-command", f"git runs this value as a command {rule.when}"
    return None


def _find_line(lines: list[str], key: str) -> int | None:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*(=|$)", re.IGNORECASE)
    for number, line in enumerate(lines, start=1):
        if pattern.match(line):
            return number
    return None
