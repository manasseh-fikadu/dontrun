"""Find `.git` folders anywhere in a tree.

Zips often wrap the project in a top-level folder (`Python/.git/...`), and a
project can hold nested repos, so checks never assume `.git` sits at the root.
"""

from dontrun.tree import FileTree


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
