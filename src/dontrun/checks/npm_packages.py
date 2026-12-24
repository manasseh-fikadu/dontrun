"""npm dependencies that the GitHub Advisory Database lists as malware.

The list ships with dontrun in `data/malicious_npm.tsv`, and
`scripts/update_malicious_packages.py` rebuilds it. This check reads only
that file and never the network.

Names must match exactly, so `jsonwebauth-utils` doesn't match `jsonwebauth`.
Where an advisory names only some versions, a lockfile entry must have one of
them, and a package.json entry must pin one exactly. A package.json range such
as `^1.0.0` isn't reported then, because the lockfile decides which version
npm installs.

Many listed names are dependency-confusion copies of a company's private
scoped packages. A scoped package is skipped when the project shows it comes
from another registry: a `.npmrc`, `.yarnrc` or `.yarnrc.yml` in the same
folder or a parent folder maps its scope to another host, or a lockfile there
resolves it from another host. Only files inside the project count, never the
user's own config.

Local dependencies never come from the npm registry, so the list doesn't
apply to them: a `file:`, `link:`, `workspace:` or `portal:` spec, a lockfile
entry with `"link": true` or a relative `resolved`, and a yarn or pnpm entry
resolved through one of those protocols. A package.json with a top-level
`unity` field is a Unity package manifest, whose dependencies come from
Unity's registry, so it is skipped too.

A dependency in a folder that a project install doesn't reach (see
`_reach.py`) is a warning that names the folder.
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import NamedTuple
from urllib.parse import urlsplit

from dontrun.checks._common import (
    CACHE_DIRS,
    JsonError,
    as_dict,
    as_str,
    basename,
    find_line,
    is_vendored,
    parent,
    parse_json,
)
from dontrun.checks._reach import Reach
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
_PUBLIC_REGISTRIES = frozenset({"registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com"})

# Specs and resolutions that point into the project or the disk, not a registry.
_LOCAL_PROTOCOL = re.compile(r"^(file|link|workspace|portal):")
_LOCAL_DESCRIPTOR = re.compile(r"@(file|link|workspace|portal):")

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
    reach = Reach(tree)
    manifests: list[tuple[str, str, list[Dep]]] = []
    # Folder prefix -> scopes and scoped names that come from another registry.
    private: dict[str, set[str]] = {}
    for path in tree.entries:
        if is_vendored(path) or any(p in CACHE_DIRS for p in path.split("/")[:-1]):
            continue
        name = basename(path)
        if name in (".npmrc", ".yarnrc", ".yarnrc.yml"):
            text = read_text(tree, path)
            if text is not None:
                scopes = _yarnrc_yml_scopes(text) if name.endswith(".yml") else _rc_scopes(text)
                private.setdefault(parent(path), set()).update(f"@{s}/" for s in scopes)
            continue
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
        deps = list(parse(text))
        manifests.append((path, text, deps))
        private.setdefault(parent(path), set()).update(
            d.name for d in deps if d.name.startswith("@") and _private_host(d.resolved)
        )
    for path, text, deps in manifests:
        reached = reach.npm_reaches(path)
        skip = _inherited(private, path)
        seen: set[tuple[str, str | None]] = set()
        for dep in deps:
            advisory = advisories().get(dep.name)
            if (
                advisory is None
                or (dep.name, dep.version) in seen
                or not advisory.covers(dep.version)
                or _from_private_registry(dep.name, skip)
            ):
                continue
            seen.add((dep.name, dep.version))
            yield _finding(path, text, dep, advisory, reached)


def _inherited(private: Mapping[str, set[str]], path: str) -> set[str]:
    """What config and lockfiles in the folder of `path` and its parents mark as private."""
    folder = parent(path)
    out: set[str] = set()
    for prefix, names in private.items():
        if folder.startswith(prefix):
            out |= names
    return out


def _from_private_registry(name: str, private: set[str]) -> bool:
    """Whether a scoped package comes from a registry other than the public one."""
    if not name.startswith("@") or "/" not in name:
        return False
    return name in private or name.split("/", 1)[0] + "/" in private


def _private_host(url: str | None) -> bool:
    """Whether `url` names a host other than the public npm registry."""
    if not url:
        return False
    try:
        host = urlsplit(url.strip().strip("\"'")).hostname
    except ValueError:
        return False
    return bool(host) and host not in _PUBLIC_REGISTRIES


def _rc_scopes(text: str) -> Iterator[str]:
    """Scopes that a `.npmrc` (`@s:registry=url`) or a `.yarnrc` (`"@s:registry" url`)
    maps to another registry."""
    for line in text.splitlines():
        match = re.fullmatch(r"\s*[\"']?@([^:\s\"']+):registry[\"']?\s*(?:=|\s)\s*(\S.*?)\s*", line)
        if match and _private_host(match.group(2)):
            yield match.group(1).lower()


def _yarnrc_yml_scopes(text: str) -> Iterator[str]:
    """Scopes whose `npmScopes.<scope>.npmRegistryServer` in `.yarnrc.yml` is another host."""
    in_scopes = False
    scope_indent = -1
    scope = ""
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            in_scopes = line.split(":", 1)[0].strip().strip("\"'") == "npmScopes"
            scope_indent = -1
            continue
        if not in_scopes:
            continue
        key, _, value = line.strip().partition(":")
        key = key.strip("\"'")
        if scope_indent == -1 or indent <= scope_indent:
            scope_indent = indent
            scope = key.removeprefix("@").lower()
        elif key == "npmRegistryServer" and _private_host(value.strip()):
            yield scope


def _finding(path: str, text: str, dep: "Dep", advisory: Advisory, reached: bool) -> Finding:
    which = (
        f"every version of {dep.name}" if advisory.ranges is None else f"{dep.name}@{dep.version}"
    )
    ids = ", ".join(advisory.ids[:3])
    snippet = text.splitlines()[dep.line - 1] if dep.line else None
    where = (
        ""
        if reached
        else f" It runs when someone installs inside {parent(path)}, which an install at the "
        "project root doesn't reach."
    )
    return Finding(
        Severity.CRITICAL if reached else Severity.WARNING,
        "known-malicious-package",
        path,
        f"GitHub advisory {ids} lists {which} as npm malware. Installing or importing it "
        "runs the attacker's code." + where,
        dep.line,
        make_snippet(snippet) if snippet else None,
    )


class Dep(NamedTuple):
    """A dependency as one file names it."""

    name: str
    version: str | None
    line: int | None
    resolved: str | None = None  # where a lockfile says it was downloaded from


def _real_name(name: str, spec: str) -> tuple[str, str]:
    """Follow an npm alias such as `"x": "npm:evil@1.0.0"` to the package it installs."""
    if spec.startswith("npm:"):
        target = spec[4:]
        at = target.find("@", 1)
        return (target, "") if at == -1 else (target[:at], target[at + 1 :])
    return name, spec


def _local_resolved(resolved: str | None) -> bool:
    """Whether a lockfile's `resolved` points at a path rather than a download."""
    if not resolved:
        return False
    value = resolved.strip().strip("\"'")
    return bool(_LOCAL_PROTOCOL.match(value)) or value.startswith(("./", "../", "/"))


def _exact(spec: str) -> str | None:
    spec = spec.strip().removeprefix("=").strip()
    return spec if _VERSION.fullmatch(spec) else None


def _package_json(text: str) -> Iterator[Dep]:
    try:
        pkg = as_dict(parse_json(text))
    except JsonError:
        return
    if "unity" in pkg:
        return  # a Unity package manifest: Unity's registry, never npm
    for field in _DEP_FIELDS:
        for dep, spec in as_dict(pkg.get(field)).items():
            if not isinstance(spec, str) or _LOCAL_PROTOCOL.match(spec.strip()):
                continue
            name, spec = _real_name(dep, spec)
            yield Dep(name, _exact(spec), find_line(text, f'"{dep}"'))


def _npm_lock(text: str) -> Iterator[Dep]:
    try:
        lock = as_dict(parse_json(text))
    except JsonError:
        return
    # lockfileVersion 2 and 3: a flat map of install paths.
    for key, value in as_dict(lock.get("packages")).items():
        entry = as_dict(value)
        if "node_modules/" not in key or entry.get("link") is True:
            continue
        resolved = as_str(entry.get("resolved"))
        if _local_resolved(resolved) or _LOCAL_PROTOCOL.match(as_str(entry.get("version")) or ""):
            continue
        name = as_str(entry.get("name")) or key.rsplit("node_modules/", 1)[1]
        line = find_line(text, f'"{key}"')
        yield Dep(name, as_str(entry.get("version")), line, resolved)
    # lockfileVersion 1: nested dependencies.
    yield from _npm_lock_v1(text, as_dict(lock.get("dependencies")), 0)


def _npm_lock_v1(text: str, deps: dict[str, object], depth: int) -> Iterator[Dep]:
    if depth > 50:
        return
    for name, value in deps.items():
        entry = as_dict(value)
        version = as_str(entry.get("version")) or ""
        if _LOCAL_PROTOCOL.match(version) or _local_resolved(as_str(entry.get("resolved"))):
            yield from _npm_lock_v1(text, as_dict(entry.get("dependencies")), depth + 1)
            continue
        real, version = _real_name(name, version)
        line = find_line(text, f'"{name}": {{') or find_line(text, f'"{name}"')
        yield Dep(real, version or None, line, as_str(entry.get("resolved")))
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
    # Each block: the names in its header line, the line number, and its fields.
    blocks: list[tuple[list[str], int, dict[str, str]]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            # A local descriptor (`x@file:../x`, `x@workspace:.`) isn't from a registry.
            descriptors = [
                d for d in line.rstrip().rstrip(":").split(",") if not _LOCAL_DESCRIPTOR.search(d)
            ]
            names = list(dict.fromkeys(_descriptor_name(d) for d in descriptors))
            blocks.append((names, number, {}))
            continue
        match = re.fullmatch(r"\s+(version|resolved|resolution):?\s+\"?([^\"\s]+)\"?\s*", line)
        if match and blocks:
            blocks[-1][2].setdefault(match.group(1), match.group(2))
    for names, header, fields in blocks:
        version = fields.get("version")
        resolution = fields.get("resolution", "")
        if version is None or _LOCAL_DESCRIPTOR.search(resolution):
            continue
        if _local_resolved(fields.get("resolved")):
            continue
        for name in names:
            yield Dep(name, version, header, fields.get("resolved"))


_PNPM_KEY = re.compile(r"\s{2}['\"]?(/?[^'\"\s:]+)['\"]?:\s*")


_PNPM_TARBALL = re.compile(r"\btarball:\s*['\"]?([^'\",}\s]+)")


def _pnpm_lock(text: str) -> Iterator[Dep]:
    section = ""
    current: Dep | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        if line and not line[0].isspace():
            section = line.split(":", 1)[0].strip()
            if current:
                yield current
            current = None
            continue
        if section not in ("packages", "snapshots"):
            continue
        match = _PNPM_KEY.fullmatch(line)
        if match is not None:
            if current:
                yield current
            parsed = _pnpm_package(match.group(1))
            current = Dep(parsed[0], parsed[1], number) if parsed else None
            continue
        # A package from another registry has its tarball URL in `resolution`.
        tarball = _PNPM_TARBALL.search(line)
        if tarball and current and current.resolved is None:
            current = current._replace(resolved=tarball.group(1))
    if current:
        yield current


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
