"""Find `.git` folders anywhere in a tree.

Zips often wrap the project in a top-level folder (`Python/.git/...`), and a
project can hold nested repos, so checks never assume `.git` sits at the root.
"""

import io
import posixpath

from dulwich.config import ConfigFile

from dontrun.tree import FileTree, read_text


def git_dirs(tree: FileTree) -> list[str]:
    """Return every `.git` folder path, such as `.git` or `Python/.git`."""
    found: set[str] = set()
    for path in tree.entries:
        parts = path.split("/")
        # Stop at the first .git: anything deeper is git's own data.
        for i, part in enumerate(parts[:-1]):
            if part == ".git":
                found.add("/".join(parts[: i + 1]))
                break
    return sorted(found)


def children(tree: FileTree, folder: str) -> list[str]:
    """Paths of the entries directly inside `folder`."""
    prefix = folder + "/"
    return sorted(p for p in tree.entries if p.startswith(prefix) and "/" not in p[len(prefix) :])


def work_tree(git_dir: str) -> str:
    """The project folder a `.git` folder belongs to, as a prefix ("" or "a/b/")."""
    return git_dir[: -len(".git")]


def resolve(base: str, value: str) -> str | None:
    """Join a relative path setting onto `base`; None if absolute or outside the tree."""
    value = value.strip().replace("\\", "/")
    if not value or value.startswith(("/", "~", "$")) or value[1:2] == ":":
        return None
    joined = posixpath.normpath(base + value)
    if joined == "." or joined.startswith("../") or joined == "..":
        return None
    return joined


def hooks_path(tree: FileTree, git_dir: str) -> str | None:
    """core.hooksPath from the repo's config, as a tree path, if it points inside."""
    text = read_text(tree, f"{git_dir}/config") if f"{git_dir}/config" in tree.entries else None
    if text is None:
        return None
    try:
        config = ConfigFile.from_file(io.BytesIO(text.encode("utf-8")))
    except Exception:
        return None
    for section in config.sections():
        if section != (b"core",) and [s.lower() for s in section] != [b"core"]:
            continue
        for key, value in config.items(section):
            if key.lower() == b"hookspath":
                return resolve(work_tree(git_dir), value.decode("utf-8", errors="replace"))
    return None
