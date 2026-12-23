"""npm dependencies that the GitHub Advisory Database lists as malware.

The list ships with dontrun in `data/malicious_npm.tsv`, and
`scripts/update_malicious_packages.py` rebuilds it. This check reads only
that file and never the network.

Names must match exactly, so `jsonwebauth-utils` doesn't match `jsonwebauth`.
Where an advisory names only some versions, a lockfile entry must have one of
them, and a package.json entry must pin one exactly. A package.json range such
as `^1.0.0` isn't reported then, because the lockfile decides which version
npm installs.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from dontrun.checks._common import (
    CACHE_DIRS,
    JsonError,
    as_dict,
    as_str,
    basename,
    find_line,
    is_vendored,
    parse_json,
)
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")

_VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
_COMPARATOR = re.compile(r"(<=|>=|<|>|=)?\s*(\S+)")

VersionKey = tuple[int, int, int, tuple[tuple[int, int | str], ...]]


@dataclass(frozen=True, slots=True)
class Advisory:
    """What the bundled list says about one package name."""

    ranges: tuple[str, ...] | None  # None means every version
    ids: tuple[str, ...]

    def covers(self, version: str | None) -> bool:
        """Whether `version` is malicious. An unknown version counts only if all are."""
        if self.ranges is None:
            return True
        key = version_key(version) if version else None
        return key is not None and any(in_range(key, r) for r in self.ranges)


@cache
def advisories() -> dict[str, Advisory]:
    """Read the bundled list: one tab-separated line per package, `#` for comments."""
    text = files("dontrun").joinpath("data", "malicious_npm.tsv").read_text(encoding="utf-8")
    out: dict[str, Advisory] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        name, ids, _published, versions = line.split("\t")
        out[name] = Advisory(
            None if versions == "*" else tuple(versions.split("|")),
            tuple(f"GHSA-{i}" for i in ids.split(",")),
        )
    return out


def version_key(version: str) -> VersionKey | None:
    """A sort key that orders versions the way semver does, or None if it isn't one."""
    match = _VERSION.fullmatch(version.strip())
    if match is None:
        return None
    major, minor, patch, pre = match.groups()
    if pre is None:
        # A release sorts after every prerelease of the same version.
        pre_key: tuple[tuple[int, int | str], ...] = ((2, 0),)
    else:
        pre_key = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split("."))
    return int(major), int(minor), int(patch), pre_key


def in_range(key: VersionKey, spec: str) -> bool:
    """Whether a version is in an advisory range such as `>= 1.0.0, < 1.0.5`.

    A range dontrun can't read matches nothing, so a bad entry can't cause
    false alarms.
    """
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    if not parts:
        return False
    for part in parts:
        match = _COMPARATOR.fullmatch(part)
        bound = version_key(match.group(2)) if match else None
        if match is None or bound is None:
            return False
        op = match.group(1) or "="
        ok = {
            "=": key == bound,
            "<": key < bound,
            "<=": key <= bound,
            ">": key > bound,
            ">=": key >= bound,
        }[op]
        if not ok:
            return False
    return True


def check(tree: FileTree) -> Iterator[Finding]:
    for path in tree.entries:
        if is_vendored(path) or any(p in CACHE_DIRS for p in path.split("/")[:-1]):
            continue
        name = basename(path)
        if name == "package.json":
            parse = _package_json
        elif name in _NPM_LOCKS:
            parse = _npm_lock
        elif name == "yarn.lock":
            parse = _yarn_lock
        elif name == "pnpm-lock.yaml":
            parse = _pnpm_lock
        else:
            continue
        text = read_text(tree, path)
        if text is None:
            continue
        seen: set[tuple[str, str | None]] = set()
        for dep, version, line in parse(text):
            advisory = advisories().get(dep)
            if advisory is None or (dep, version) in seen or not advisory.covers(version):
                continue
            seen.add((dep, version))
            yield _finding(path, text, dep, version, line, advisory)


def _finding(
    path: str, text: str, dep: str, version: str | None, line: int | None, advisory: Advisory
) -> Finding:
    which = f"every version of {dep}" if advisory.ranges is None else f"{dep}@{version}"
    ids = ", ".join(advisory.ids[:3])
    snippet = text.splitlines()[line - 1] if line else None
    return Finding(
        Severity.CRITICAL,
        "known-malicious-package",
        path,
        f"GitHub advisory {ids} lists {which} as npm malware. Installing or importing it "
        "runs the attacker's code.",
        line,
        make_snippet(snippet) if snippet else None,
    )


# Each parser yields (package name, version or None, line number or None).
Dep = tuple[str, str | None, int | None]


def _real_name(name: str, spec: str) -> tuple[str, str]:
    """Follow an npm alias such as `"x": "npm:evil@1.0.0"` to the package it installs."""
    if spec.startswith("npm:"):
        target = spec[4:]
        at = target.find("@", 1)
        return (target, "") if at == -1 else (target[:at], target[at + 1 :])
    return name, spec


def _exact(spec: str) -> str | None:
    spec = spec.strip().removeprefix("=").strip()
    return spec if _VERSION.fullmatch(spec) else None


def _package_json(text: str) -> Iterator[Dep]:
    try:
        pkg = as_dict(parse_json(text))
    except JsonError:
        return
    for field in _DEP_FIELDS:
        for dep, spec in as_dict(pkg.get(field)).items():
            if not isinstance(spec, str):
                continue
            name, spec = _real_name(dep, spec)
            yield name, _exact(spec), find_line(text, f'"{dep}"')


def _npm_lock(text: str) -> Iterator[Dep]:
    try:
        lock = as_dict(parse_json(text))
    except JsonError:
        return
    # lockfileVersion 2 and 3: a flat map of install paths.
    for key, value in as_dict(lock.get("packages")).items():
        entry = as_dict(value)
        if "node_modules/" not in key:
            continue
        name = as_str(entry.get("name")) or key.rsplit("node_modules/", 1)[1]
        yield name, as_str(entry.get("version")), find_line(text, f'"{key}"')
    # lockfileVersion 1: nested dependencies.
    yield from _npm_lock_v1(text, as_dict(lock.get("dependencies")), 0)


def _npm_lock_v1(text: str, deps: dict[str, object], depth: int) -> Iterator[Dep]:
    if depth > 50:
        return
    for name, value in deps.items():
        entry = as_dict(value)
        version = as_str(entry.get("version")) or ""
        real, version = _real_name(name, version)
        line = find_line(text, f'"{name}": {{') or find_line(text, f'"{name}"')
        yield real, version or None, line
        yield from _npm_lock_v1(text, as_dict(entry.get("dependencies")), depth + 1)


def _descriptor_name(descriptor: str) -> str:
    """The package in a yarn.lock descriptor: `x@^1`, `@s/x@npm:^1`, `a@npm:evil@1`."""
    descriptor = descriptor.strip().strip("\"'")
    at = descriptor.find("@", 1)
    if at == -1:
        return descriptor
    name, rest = descriptor[:at], descriptor[at + 1 :]
    if rest.startswith("npm:") and rest.find("@", 5) != -1:
        return _real_name(name, rest)[0]
    return name


def _yarn_lock(text: str) -> Iterator[Dep]:
    names: list[str] = []
    header = 0
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            header = number
            names = list(
                dict.fromkeys(_descriptor_name(d) for d in line.rstrip().rstrip(":").split(","))
            )
            continue
        match = re.fullmatch(r"\s+version:?\s+\"?([^\"\s]+)\"?\s*", line)
        if match and names:
            for name in names:
                yield name, match.group(1), header
            names = []


_PNPM_KEY = re.compile(r"\s{2}['\"]?(/?[^'\"\s:]+)['\"]?:\s*")


def _pnpm_lock(text: str) -> Iterator[Dep]:
    section = ""
    for number, line in enumerate(text.splitlines(), start=1):
        if line and not line[0].isspace():
            section = line.split(":", 1)[0].strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        match = _PNPM_KEY.fullmatch(line)
        if match is None:
            continue
        parsed = _pnpm_package(match.group(1))
        if parsed:
            yield parsed[0], parsed[1], number


def _pnpm_package(key: str) -> tuple[str, str] | None:
    """Split a pnpm package key: `/x/1.0.0` (v5), `/x@1.0.0` (v6) or `x@1.0.0(peer)` (v9)."""
    key = key.removeprefix("/").split("(", 1)[0]
    at = key.find("@", 1)
    if at != -1:
        name, version = key[:at], key[at + 1 :]
    else:
        name, _, version = key.rpartition("/")
    version = version.split("_", 1)[0]
    return (name, version) if name and _VERSION.fullmatch(version) else None
