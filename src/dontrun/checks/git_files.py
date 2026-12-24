"""`.gitattributes` and `.gitmodules`: committed files that steer what git runs."""

import io
import re
from collections.abc import Iterator

from dulwich.config import ConfigFile

from dontrun.checks._common import basename, is_vendored
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import EntryKind, FileTree, read_text

# Drivers that need no config, or that are too common to report. Built-in diff
# drivers only change hunk headers; they never run a command. `merge=ours` is
# a common convention that users define as `git config merge.ours.driver true`.
_KNOWN_DRIVERS: dict[str, frozenset[str]] = {
    "filter": frozenset({"lfs"}),
    "merge": frozenset({"lfs", "text", "binary", "union", "ours"}),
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

# Files bigger than this aren't searched for driver definitions.
_DEFINITION_MAX = 1024 * 1024


def check(tree: FileTree) -> Iterator[Finding]:
    defined = _Definitions(tree)
    for path in tree.entries:
        if is_vendored(path):
            continue
        name = basename(path)
        if name == ".gitattributes" or path.endswith(".git/info/attributes"):
            yield from _attributes(tree, path, defined)
        elif name == ".gitmodules":
            yield from _modules(tree, path)


class _Definitions:
    """Finds files in the tree that define a driver.

    A repo can't ship git config that git reads on clone, so a driver runs a
    command only if some config defines it. That config comes from a setup
    script, a doc that says which `git config` line to run, or a shipped
    `.git/config`. With none of those in the tree, the attribute does nothing
    unless the user's own config already has the driver. Reading every file
    is slow, so it happens once, and only when an unknown driver shows up.
    """

    def __init__(self, tree: FileTree) -> None:
        self._tree = tree
        self._texts: list[str] | None = None

    def __call__(self, kind: str, driver: str) -> bool:
        if self._texts is None:
            self._texts = list(self._read())
        dotted = f"{kind}.{driver}.".lower()
        section = re.compile(rf'\[\s*{kind}\s+"{re.escape(driver)}"\s*\]', re.IGNORECASE)
        return any(dotted in t or section.search(t) for t in self._texts)

    def _read(self) -> Iterator[str]:
        for path, entry in self._tree.entries.items():
            if entry.kind is not EntryKind.FILE or is_vendored(path):
                continue
            if entry.size is not None and entry.size > _DEFINITION_MAX:
                continue
            if basename(path) == ".gitattributes" or "/.git/objects/" in f"/{path}":
                continue
            data = self._tree.read(path)
            if data is not None and b"\0" not in data[:8000]:
                yield data.decode("utf-8", errors="replace").lower()


def _attributes(tree: FileTree, path: str, defined: _Definitions) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for kind, driver in _DRIVER_ATTR.findall(stripped):
            if driver in _KNOWN_DRIVERS[kind] or not defined(kind, driver):
                continue
            yield Finding(
                Severity.WARNING,
                "gitattributes-driver",
                path,
                f"assigns files to the {kind} driver {driver!r}, and a file in the project "
                f"defines {kind}.{driver}. git runs that driver's command on checkout, diff "
                "or merge once a git config holds the definition.",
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
