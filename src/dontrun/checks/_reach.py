"""Which install files a plain install of the project runs.

`npm install` at a project root runs the root package.json, its workspace
members and its `file:` and `link:` dependencies. `pip install .` runs the
root setup.py or pyproject.toml. An install file anywhere else runs only when
someone installs inside its folder, so checks report it as a warning.

A project root is the tree root, a single folder that wraps the whole tree
(zips often have one), or the folder of any `.git` inside the tree.

A file under a folder with a common app name (`backend`, `client` and so
on) counts as reached. Fake job assessments tell the candidate to run
`cd backend && npm install`, so payloads sit in those folders.

A path rule like this one helps an attacker only when the victim installs
in an unusual subfolder by hand. The finding still shows there, as a warning.
"""

import posixpath
import re
from functools import cache

from dontrun.checks._common import (
    JsonError,
    as_dict,
    as_list,
    as_str,
    parse_json,
)
from dontrun.checks._git import git_dirs, work_tree
from dontrun.tree import FileTree, read_text

APP_DIRS = frozenset({"backend", "frontend", "server", "client", "api", "web", "app"})

_LOCAL_SPEC = re.compile(r"^(file|link):(.+)$")
_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


class Reach:
    """The project roots of a tree and the package.json folders an install there runs."""

    def __init__(self, tree: FileTree) -> None:
        self.roots = project_roots(tree)
        self.npm = _npm_reach(tree, self.roots)

    def npm_reaches(self, path: str) -> bool:
        """True when `npm install` at a project root reads this package.json or lockfile."""
        folder = _folder(path)
        return folder in self.npm or folder in self.roots or _in_app_dir(folder, self.roots)

    def pip_reaches(self, path: str) -> bool:
        """True when `pip install .` at a project root runs this file."""
        folder = _folder(path)
        return folder in self.roots or _in_app_dir(folder, self.roots)

    def root_of(self, path: str) -> str:
        """The deepest project root that holds `path`."""
        return root_of(self.roots, path)


def _folder(path: str) -> str:
    return path.rsplit("/", 1)[0] + "/" if "/" in path else ""


def root_of(roots: frozenset[str], path: str) -> str:
    """The deepest project root that holds `path`."""
    return max((r for r in roots if path.startswith(r)), key=len, default="")


def project_roots(tree: FileTree) -> frozenset[str]:
    """Folders (as prefixes) where someone would run the project's install."""
    roots = {""}
    # The folder every entry sits in: a zip's wrapper folder, or the folder of
    # a nested repo when this is one of its branches.
    folders = [p.split("/")[:-1] for p in tree.entries if not p.startswith("__MACOSX/")]
    if folders:
        common = folders[0]
        for parts in folders[1:]:
            n = 0
            while n < min(len(common), len(parts)) and common[n] == parts[n]:
                n += 1
            common = common[:n]
        if common:
            roots.add("/".join(common) + "/")
    roots.update(work_tree(g) for g in git_dirs(tree))
    return frozenset(roots)


def _in_app_dir(folder: str, roots: frozenset[str]) -> bool:
    root = root_of(roots, folder)
    parts = folder[len(root) :].split("/")[:-1]
    return any(part.lower() in APP_DIRS for part in parts)


def _npm_reach(tree: FileTree, roots: frozenset[str]) -> frozenset[str]:
    """Folders (as prefixes) whose package.json an install at a root runs."""
    folders = {f.rsplit("/", 1)[0] + "/" for f in tree.entries if f.endswith("/package.json")}
    if "package.json" in tree.entries:
        folders.add("")
    reached: set[str] = set()
    todo = [r for r in roots if r in folders]
    for root in roots:
        globs = _workspace_globs(tree, root)
        for folder in folders:
            rel = folder[len(root) :].rstrip("/")
            if folder.startswith(root) and rel and any(g.fullmatch(rel) for g in globs):
                todo.append(folder)
    while todo:
        folder = todo.pop()
        if folder in reached:
            continue
        reached.add(folder)
        for target in _local_deps(tree, folder):
            if target in folders:
                todo.append(target)
    return frozenset(reached)


def _workspace_globs(tree: FileTree, root: str) -> list[re.Pattern[str]]:
    patterns: list[str] = []
    pkg = _package(tree, f"{root}package.json")
    workspaces = pkg.get("workspaces")
    for value in as_list(workspaces) or as_list(as_dict(workspaces).get("packages")):
        if isinstance(value, str):
            patterns.append(value)
    yaml = f"{root}pnpm-workspace.yaml"
    if yaml in tree.entries:
        patterns.extend(_pnpm_packages(read_text(tree, yaml) or ""))
    return [_glob(p) for p in patterns if p.strip() and not p.strip().startswith("!")]


def _pnpm_packages(text: str) -> list[str]:
    """The `packages:` list of a pnpm-workspace.yaml, read without a YAML parser."""
    out: list[str] = []
    inside = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            key, _, rest = line.partition(":")
            inside = key.strip() == "packages"
            if inside and rest.strip().startswith("["):
                out.extend(v.strip().strip("'\"") for v in rest.strip(" []").split(","))
                inside = False
            continue
        item = line.strip()
        if inside and item.startswith("-"):
            out.append(item[1:].split(" #", 1)[0].strip().strip("'\""))
    return out


@cache
def _glob(pattern: str) -> re.Pattern[str]:
    """A workspace glob as a regex on folder paths. Unknown syntax matches more, not less."""
    pattern = pattern.strip().removeprefix("./").rstrip("/")
    out: list[str] = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c in "{[":
            out.append(".*")  # braces and classes: match anything here
            close = pattern.find("}" if c == "{" else "]", i)
            i = len(pattern) if close == -1 else close + 1
            continue
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out))


def _local_deps(tree: FileTree, folder: str) -> list[str]:
    pkg = _package(tree, f"{folder}package.json")
    out: list[str] = []
    for field in _DEP_FIELDS:
        for spec in as_dict(pkg.get(field)).values():
            match = _LOCAL_SPEC.match(as_str(spec) or "")
            if match is None:
                continue
            target = posixpath.normpath(posixpath.join(folder or ".", match.group(2).strip()))
            if target != "." and not target.startswith(".."):
                out.append(f"{target}/")
            elif target == ".":
                out.append("")
    return out


def _package(tree: FileTree, path: str) -> dict[str, object]:
    if path not in tree.entries:
        return {}
    try:
        return as_dict(parse_json(read_text(tree, path) or ""))
    except JsonError:
        return {}
