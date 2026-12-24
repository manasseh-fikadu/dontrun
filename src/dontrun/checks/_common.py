"""Helpers shared by checks: picking the line to show, JSONC, path tests."""

import json
import re
from typing import cast

from dontrun.finding import make_snippet

# Text that fetches, decodes or spawns something. A command that matches is
# more telling than one that doesn't, so checks use it to raise severity or to
# choose which line to show.
SUSPICIOUS = re.compile(
    r"curl|wget|Invoke-WebRequest|\biwr\b|Invoke-Expression|\biex\b|https?://|base64|\beval\b|"
    r"\|\s*(ba|z|da)?sh\b|cmd(\.exe)?\b|powershell|python[0-9.]*\s+-c|\bnode\s+-e|"
    r"\bexec\(|__import__|\bsocket\b|subprocess|os\.system|os\.popen|child_process|"
    r"urllib|requests\.(get|post)|fromCharCode|\\x[0-9a-f]{2}",
    re.IGNORECASE,
)

# Python calls that run commands, fetch, or decode hidden code. Plain URLs are
# left out: every setup.py has one in its metadata. subprocess counts only as
# a call (or an import under another name), since `import subprocess` alone
# runs nothing and many build scripts have it.
PY_SUSPICIOUS = re.compile(
    r"os\.system|os\.popen|os\.exec|subprocess\.\w+\s*\(|getattr\(\s*subprocess\b|"
    r"import\s+subprocess\s+as\b|"
    r"\b(Popen|check_output|check_call|getoutput|getstatusoutput)\(|pty\.spawn|\bexec\(|"
    r"\beval\(|__import__|\bsocket\b|urlopen|urllib\.request|requests\.(get|post)|httpx\.|"
    r"b64decode|marshal\.loads|zlib\.decompress|codecs\.decode|\bcompile\(|curl|wget"
)

RAW_IP_URL = re.compile(r"\b[a-z][\w+.-]*://\d{1,3}(\.\d{1,3}){3}\b", re.IGNORECASE)

# Folders that hold installed third-party code. Install scripts and test files
# in there belong to dependencies, not to the project being scanned.
_VENDOR_DIRS = frozenset({"node_modules", "site-packages", "dist-packages", "bower_components"})


# Build caches and tool state: never project config, and often huge.
CACHE_DIRS = frozenset(
    {
        ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", "target", ".venv",
        "venv", ".tox", ".nox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__",
    }
)  # fmt: skip


# Folders that hold tests and test data. A rule may drop a warning here, never
# a critical finding: `npm test` and `pytest` do run code in these folders.
TEST_DIRS = frozenset(
    {
        "test", "tests", "__tests__", "spec", "testing", "e2e", "fixtures", "__fixtures__",
        "testdata", "test-pages", "vcr_cassettes", "cassettes",
    }
)  # fmt: skip


def is_test_path(path: str) -> bool:
    return any(part.lower() in TEST_DIRS for part in path.split("/")[:-1])


def is_vendored(path: str) -> bool:
    return any(part in _VENDOR_DIRS for part in path.split("/")[:-1])


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def parent(path: str) -> str:
    """The folder holding `path`, as a prefix ending in `/`, or "" at the root."""
    return path.rsplit("/", 1)[0] + "/" if "/" in path else ""


def pick_line(text: str | None, comment: str = "#") -> tuple[int | None, str | None]:
    """Choose the line to show: the first suspicious one, else the first non-comment."""
    if not text:
        return None, None
    first: tuple[int, str] | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(comment):
            continue
        if SUSPICIOUS.search(stripped):
            return number, make_snippet(stripped)
        if first is None:
            first = (number, make_snippet(stripped))
    return first if first is not None else (None, None)


def find_line(text: str, needle: str, start: int = 1) -> int | None:
    """1-based number of the first line at or after `start` that contains `needle`."""
    for number, line in enumerate(text.splitlines(), start=1):
        if number >= start and needle in line:
            return number
    return None


def first_suspicious_line(text: str) -> tuple[int, str] | None:
    for number, line in enumerate(text.splitlines(), start=1):
        if SUSPICIOUS.search(line):
            return number, make_snippet(line)
    return None


class JsonError(ValueError):
    pass


def parse_json(text: str, *, jsonc: bool = False) -> object:
    """Parse JSON, or JSONC (comments and trailing commas) as VS Code reads it."""
    try:
        return cast(object, json.loads(_strip_jsonc(text) if jsonc else text))
    except ValueError as err:
        raise JsonError(str(err)) from err


def as_dict(value: object) -> dict[str, object]:
    """`value` if it's a JSON object, else an empty dict."""
    if isinstance(value, dict):
        return {str(k): v for k, v in cast(dict[object, object], value).items()}
    return {}


def as_object(value: object) -> dict[str, object] | None:
    """`value` if it's a JSON object, else None."""
    if not isinstance(value, dict):
        return None
    return {str(k): v for k, v in cast(dict[object, object], value).items()}


def as_list(value: object) -> list[object]:
    return cast(list[object], value) if isinstance(value, list) else []


def as_str(value: object) -> str | None:
    return value if isinstance(value, str) else None


def command_text(value: object) -> str | None:
    """A command given as a string, a list of args, or an object of named commands."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(str(v) for v in cast(list[object], value))
    if isinstance(value, dict):
        parts = [command_text(v) for v in cast(dict[object, object], value).values()]
        return " && ".join(p for p in parts if p)
    return None


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments, then trailing commas, outside strings."""
    return _drop_trailing_commas(_drop_comments(text))


def _string_end(text: str, i: int) -> int:
    """Index just past the JSON string that starts at text[i] == '"'."""
    j, n = i + 1, len(text)
    while j < n and text[j] != '"':
        j += 2 if text[j] == "\\" else 1
    return j + 1


def _drop_comments(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == '"':
            j = _string_end(text, i)
            out.append(text[i:j])
            i = j
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _drop_trailing_commas(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = _string_end(text, i)
            out.append(text[i:j])
            i = j
            continue
        if c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)
