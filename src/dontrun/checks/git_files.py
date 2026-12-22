"""`.gitattributes` and `.gitmodules`: committed files that steer what git runs."""

import io
import re
from collections.abc import Iterator

from dulwich.config import ConfigFile

from dontrun.checks._common import basename, is_vendored
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

# Drivers that need no config, or that are too common to report. Built-in diff
# drivers only change hunk headers; they never run a command.
_KNOWN_DRIVERS: dict[str, frozenset[str]] = {
    "filter": frozenset({"lfs"}),
    "merge": frozenset({"lfs", "text", "binary", "union"}),
    "diff": frozenset(
        {
            "lfs", "ada", "bash", "bibtex", "cpp", "csharp", "css", "dts", "elixir",
            "fortran", "fountain", "golang", "html", "java", "kotlin", "markdown",
            "matlab", "objc", "pascal", "perl", "php", "python", "ruby", "rust",
            "scheme", "tex", "astextplain",
        }
    ),
}  # fmt: skip

_DRIVER_ATTR = re.compile(r"(?<![\w-])(filter|diff|merge)=([^\s]+)")


def check(tree: FileTree) -> Iterator[Finding]:
    for path in tree.entries:
        if is_vendored(path):
            continue
        name = basename(path)
        if name == ".gitattributes" or path.endswith(".git/info/attributes"):
            yield from _attributes(tree, path)
        elif name == ".gitmodules":
            yield from _modules(tree, path)


def _attributes(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for kind, driver in _DRIVER_ATTR.findall(stripped):
            if driver in _KNOWN_DRIVERS[kind]:
                continue
            yield Finding(
                Severity.WARNING,
                "gitattributes-driver",
                path,
                f"assigns files to the {kind} driver {driver!r}. git runs that driver's "
                f"command on checkout, diff or merge if any config defines {kind}.{driver}.",
                number,
                make_snippet(stripped),
            )


def _modules(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    try:
        config = ConfigFile.from_file(io.BytesIO(text.encode("utf-8")))
    except Exception:  # git refuses an unparsable .gitmodules too
        return
    lines = text.splitlines()
    for section in config.sections():
        if section[0].lower() != b"submodule" or len(section) < 2:
            continue
        for raw_key, raw_value in config.items(section):
            key = raw_key.decode("utf-8", errors="replace").lower()
            value = raw_value.decode("utf-8", errors="replace").strip()
            verdict = _judge_module(key, value)
            if verdict is None:
                continue
            severity, message = verdict
            yield Finding(
                severity,
                "gitmodules",
                path,
                message,
                _line_of(lines, raw_key.decode("utf-8", errors="replace"), value),
                make_snippet(f"{key} = {value}"),
            )


def _judge_module(key: str, value: str) -> tuple[Severity, str] | None:
    if key == "path":
        parts = value.replace("\\", "/").split("/")
        if value.startswith("/") or ".." in parts or any(p.lower() == ".git" for p in parts):
            return (
                Severity.CRITICAL,
                "submodule path escapes the project or points into .git; old git "
                "versions write hooks through paths like this",
            )
    elif key == "url":
        if value.startswith("-"):
            return (
                Severity.CRITICAL,
                "submodule URL starts with '-', which old git versions pass to ssh as an option",
            )
        if value.lower().startswith(("ext::", "fd::")):
            return (
                Severity.WARNING,
                "submodule URL uses a transport that runs a command; git blocks it unless "
                "protocol.allow lets it through",
            )
    elif key == "update" and value.startswith("!"):
        return (
            Severity.WARNING,
            "submodule update runs a shell command; current git ignores this in .gitmodules",
        )
    return None


def _line_of(lines: list[str], key: str, value: str) -> int | None:
    for number, line in enumerate(lines, start=1):
        if key.lower() in line.lower() and value in line:
            return number
    return None
