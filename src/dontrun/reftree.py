"""A FileTree for the files of one git commit, read straight from `.git`.

The Upwork sample hid its brief on a branch so that reading it meant running
`git checkout`, which fired the hook. Scanning every branch and tag this way
shows what each checkout would bring in, without checking anything out.
"""

import stat
import unicodedata

from dulwich.objects import Commit, Tree

from dontrun.finding import Severity
from dontrun.gitobjects import TYPE_NAMES, BudgetExceeded, GitReadError, ObjectReader
from dontrun.tree import BaseTree, Entry, EntryKind, Limits

MAX_TREE_DEPTH = 100
_GITLINK = 0o160000


class RefTree(BaseTree):
    """The files of `commit`, with paths under `prefix` (the repo's folder in the scan)."""

    def __init__(
        self, reader: ObjectReader, commit: str, prefix: str, label: str, limits: Limits
    ) -> None:
        super().__init__(label, limits)
        self._reader = reader
        self._blobs: dict[str, str] = {}
        self.content_memo = reader.content_memo
        # Set when reads stopped at the total size limit; the scanner reports it once.
        self.truncated = False
        commit_obj = reader.parse(commit, Commit)
        assert isinstance(commit_obj, Commit)
        self.tree_id = commit_obj.tree.decode()
        self._walk(self.tree_id, prefix)

    def _walk(self, root: str, prefix: str) -> None:
        stack: list[tuple[str, str, int]] = [(root, prefix, 0)]
        while stack:
            sha, folder, depth = stack.pop()
            if depth > MAX_TREE_DEPTH:
                self._issue(Severity.WARNING, "git-tree-too-deep", folder or ".", "not scanned")
                continue
            try:
                tree = self._reader.parse(sha, Tree)
            except GitReadError as err:
                if depth == 0 or isinstance(err, BudgetExceeded):
                    raise
                self._issue(Severity.WARNING, "unreadable", folder, f"not scanned: {err}")
                continue
            assert isinstance(tree, Tree)
            for item in tree.iteritems():
                name = item.path.decode("utf-8", errors="replace")
                path = folder + name
                if _unsafe_name(name):
                    self._issue(
                        Severity.CRITICAL,
                        "git-tree-unsafe-path",
                        path,
                        "the commit holds a path that git refuses to check out on current "
                        "versions; older ones write it into .git or outside the project",
                    )
                    continue
                mode = item.mode
                blob = item.sha.decode()
                if stat.S_ISDIR(mode):
                    stack.append((blob, path + "/", depth + 1))
                elif mode == _GITLINK:
                    continue  # a submodule commit; its files aren't in this repo
                elif len(self._entries) >= self._limits.max_entries:
                    self._issue(
                        Severity.WARNING,
                        "git-tree-too-many-entries",
                        path,
                        "stopped here: the commit has more files than the entry limit",
                    )
                    return
                elif stat.S_ISLNK(mode):
                    target = self._blob(path, blob, limit=4096)
                    if target is not None:
                        link = target.decode("utf-8", errors="replace")
                        self._entries[path] = Entry(path, EntryKind.SYMLINK, len(link), 0o777, link)
                else:
                    self._blobs[path] = blob
                    self._entries[path] = Entry(path, EntryKind.FILE, None, stat.S_IMODE(mode))

    def blob_id(self, path: str) -> str | None:
        return self._blobs.get(path)

    def _blob(self, path: str, sha: str, limit: int) -> bytes | None:
        if self.truncated:
            return None
        try:
            type_num, data = self._reader.get(sha)
        except BudgetExceeded:
            self.truncated = True
            return None
        except GitReadError as err:
            self._issue(Severity.WARNING, "unreadable", path, f"not scanned: {err}")
            return None
        if TYPE_NAMES.get(type_num) != b"blob":
            self._issue(Severity.WARNING, "unreadable", path, "not scanned: not a blob")
            return None
        if len(data) > limit:
            self._issue(Severity.WARNING, "file-too-large", path, "not scanned: over the limit")
            return None
        return data

    def read(self, path: str) -> bytes | None:
        sha = self._blobs.get(path)
        if sha is None:
            return None
        return self._blob(path, sha, self._limits.max_file_size)


_INVISIBLE = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff", "\u202a", "\u202e",
}  # fmt: skip


def _unsafe_name(name: str) -> bool:
    """Names git refuses on checkout: `.`, `..`, and `.git` in its disguises.

    NTFS ignores trailing dots and spaces and knows the 8.3 name GIT~1. HFS+
    ignores some invisible characters. Each of these was a real git CVE.
    """
    if name in ("", ".", "..") or "/" in name or "\\" in name:
        return True
    folded = "".join(c for c in unicodedata.normalize("NFC", name) if c not in _INVISIBLE)
    folded = folded.lower().rstrip(". ")
    return folded in (".git", "git~1") or folded.startswith(".git:")
