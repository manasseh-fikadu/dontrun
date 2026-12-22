"""Read-only views of a folder or a zip, so every check sees the same interface.

Nothing here extracts, executes or follows links. Problems found while listing
(unsafe zip paths, oversized entries, unreadable files) become findings in
`issues` instead of exceptions, so one bad entry doesn't stop the scan.
"""

import os
import stat
import zipfile
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import IO, Protocol, Self

from dontrun.finding import Finding, Severity

MIB = 1024 * 1024

# A small file can compress far past any sane ratio (a 10 KB file of spaces),
# so the ratio limit only applies to entries bigger than this.
RATIO_CHECK_MIN_SIZE = 1 * MIB


class EntryKind(StrEnum):
    FILE = "file"
    SYMLINK = "symlink"


@dataclass(frozen=True, slots=True)
class Entry:
    """A file or symlink in a tree. Directories aren't listed."""

    path: str
    kind: EntryKind
    size: int | None  # None when the size is unknown until read (git trees)
    mode: int = 0
    link_target: str | None = None


@dataclass(frozen=True, slots=True)
class Limits:
    max_file_size: int = 50 * MIB
    max_total_size: int = 500 * MIB
    max_entries: int = 100_000
    max_ratio: float = 100.0


class FileTree(Protocol):
    @property
    def label(self) -> str:
        """What was scanned, for reports."""
        ...

    @property
    def entries(self) -> Mapping[str, Entry]:
        """Every readable file and symlink, keyed by relative `/` path."""
        ...

    @property
    def issues(self) -> list[Finding]:
        """Findings about the tree itself, collected while listing and reading."""
        ...

    def read(self, path: str) -> bytes | None:
        """Return a file's bytes, or None (and record an issue) if unreadable."""
        ...

    def close(self) -> None: ...


def read_text(tree: FileTree, path: str) -> str | None:
    data = tree.read(path)
    if data is None:
        return None
    return data.decode("utf-8", errors="replace")


def escapes_root(entry_path: str, target: str) -> bool:
    """True if a symlink at `entry_path` pointing at `target` leaves the tree."""
    target = target.replace("\\", "/")
    if target.startswith("/") or _has_drive(target):
        return True
    depth = entry_path.count("/")  # number of parent folders of the link
    for part in target.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        elif part not in ("", "."):
            depth += 1
    return False


def _has_drive(path: str) -> bool:
    return len(path) >= 2 and path[1] == ":" and path[0].isalpha()


class BaseTree:
    def __init__(self, label: str, limits: Limits) -> None:
        self._label = label
        self._limits = limits
        self._entries: dict[str, Entry] = {}
        self._issues: list[Finding] = []

    @property
    def label(self) -> str:
        return self._label

    @property
    def entries(self) -> Mapping[str, Entry]:
        return self._entries

    @property
    def issues(self) -> list[Finding]:
        return self._issues

    def _issue(self, severity: Severity, rule_id: str, path: str, message: str) -> None:
        self._issues.append(Finding(severity, rule_id, path, message))

    def _add_symlink(self, path: str, target: str, mode: int) -> None:
        self._entries[path] = Entry(path, EntryKind.SYMLINK, len(target), mode, target)

    def close(self) -> None:
        pass

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


class DirTree(BaseTree):
    """A folder on disk. Symlinks are listed, never followed."""

    def __init__(self, root: Path, limits: Limits = Limits()) -> None:
        super().__init__(str(root), limits)
        self._root = root
        for path, st, target in self._walk(root, ""):
            if target is not None:
                self._add_symlink(path, target, stat.S_IMODE(st.st_mode))
            elif st.st_size > limits.max_file_size:
                self._issue(
                    Severity.WARNING,
                    "file-too-large",
                    path,
                    f"not scanned: {st.st_size} bytes is over the per-file limit",
                )
            else:
                self._entries[path] = Entry(
                    path, EntryKind.FILE, st.st_size, stat.S_IMODE(st.st_mode)
                )

    def _walk(self, folder: Path, prefix: str) -> Iterator[tuple[str, os.stat_result, str | None]]:
        try:
            children = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as err:
            self._issue(Severity.WARNING, "unreadable", prefix or ".", f"not scanned: {err}")
            return
        for child in children:
            path = prefix + child.name
            st = child.stat(follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                target = str(Path(child.path).readlink())
                if os.name == "nt":
                    # Windows stores link targets with backslashes; paths here use "/".
                    target = target.replace("\\", "/")
                yield path, st, target
            elif stat.S_ISDIR(st.st_mode):
                yield from self._walk(Path(child.path), path + "/")
            elif stat.S_ISREG(st.st_mode):
                yield path, st, None
            # Sockets, fifos and devices are skipped: reading a fifo would hang.

    def read(self, path: str) -> bytes | None:
        entry = self._entries.get(path)
        if entry is None or entry.kind is not EntryKind.FILE:
            return None
        try:
            # O_NOFOLLOW: if the file was swapped for a symlink after listing,
            # fail instead of reading wherever it now points.
            fd = os.open(self._root / path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as f:
                data = f.read(self._limits.max_file_size + 1)
        except OSError as err:
            self._issue(Severity.WARNING, "unreadable", path, f"not scanned: {err}")
            return None
        if len(data) > self._limits.max_file_size:
            self._issue(
                Severity.WARNING, "file-too-large", path, "not scanned: grew past the limit"
            )
            return None
        return data


class ZipTree(BaseTree):
    """A zip file, read in place without extracting anything."""

    def __init__(
        self, path: Path | IO[bytes], limits: Limits = Limits(), label: str | None = None
    ) -> None:
        super().__init__(label or str(path), limits)
        self._zip = zipfile.ZipFile(path)
        self._infos: dict[str, zipfile.ZipInfo] = {}
        try:
            self._list()
        except BaseException:
            self._zip.close()
            raise

    def _list(self) -> None:
        limits = self._limits
        total = 0
        infos = self._zip.infolist()
        if len(infos) > limits.max_entries:
            self._issue(
                Severity.WARNING,
                "zip-too-many-entries",
                ".",
                f"zip has {len(infos)} entries; only the first {limits.max_entries} were scanned",
            )
            infos = infos[: limits.max_entries]

        for info in infos:
            raw_name = info.filename
            if raw_name.endswith(("/", "\\")):
                continue
            path = _normalize_zip_path(raw_name)
            if path is None:
                self._issue(
                    Severity.CRITICAL,
                    "zip-unsafe-path",
                    raw_name,
                    "entry path leaves the extraction folder (absolute or '..'). "
                    "Some unzip tools would write it outside the project.",
                )
                continue
            if info.flag_bits & 0x1:
                self._issue(
                    Severity.WARNING,
                    "zip-encrypted",
                    path,
                    "not scanned: entry is password-protected",
                )
                continue
            if info.file_size > limits.max_file_size:
                self._issue(
                    Severity.WARNING,
                    "file-too-large",
                    path,
                    f"not scanned: {info.file_size} bytes is over the per-file limit",
                )
                continue
            if info.file_size > RATIO_CHECK_MIN_SIZE and info.file_size > limits.max_ratio * max(
                info.compress_size, 1
            ):
                self._issue(
                    Severity.WARNING,
                    "zip-bomb",
                    path,
                    f"not scanned: compresses {info.file_size // max(info.compress_size, 1)}:1, "
                    "over the ratio limit",
                )
                continue
            total += info.file_size
            if total > limits.max_total_size:
                self._issue(
                    Severity.WARNING,
                    "zip-too-large",
                    path,
                    "stopped here: the zip's total unpacked size is over the limit",
                )
                break
            if path in self._infos:
                self._issue(
                    Severity.WARNING,
                    "zip-duplicate-entry",
                    path,
                    "zip has this path more than once; scanning the last copy",
                )

            mode = (info.external_attr >> 16) & 0xFFFF if info.create_system == 3 else 0
            self._infos[path] = info
            if stat.S_ISLNK(mode):
                target = self._read_info(path, info, limit=4096)
                if target is not None:
                    link = target.decode("utf-8", errors="replace")
                    self._add_symlink(path, link, stat.S_IMODE(mode))
                    # In a folder this is normal (.venv/bin/python). In a zip,
                    # extracting a later entry through the link writes outside.
                    if escapes_root(path, link):
                        self._issue(
                            Severity.CRITICAL,
                            "symlink-escape",
                            path,
                            f"symlink points outside the project, to {link!r}. "
                            "Some unzip tools write later entries through it.",
                        )
            else:
                self._entries[path] = Entry(
                    path, EntryKind.FILE, info.file_size, stat.S_IMODE(mode)
                )

    def _read_info(self, path: str, info: zipfile.ZipInfo, limit: int) -> bytes | None:
        try:
            with self._zip.open(info) as f:
                data = f.read(limit + 1)
        except (zipfile.BadZipFile, NotImplementedError, OSError, EOFError) as err:
            self._issue(Severity.WARNING, "unreadable", path, f"not scanned: {err}")
            return None
        except Exception as err:  # zlib.error, lzma.LZMAError and friends
            self._issue(Severity.WARNING, "unreadable", path, f"not scanned: {err!r}")
            return None
        if len(data) > limit:
            # The header lied about the size.
            self._issue(Severity.WARNING, "zip-bomb", path, "not scanned: unpacks past its size")
            return None
        return data

    def read(self, path: str) -> bytes | None:
        entry = self._entries.get(path)
        info = self._infos.get(path)
        if entry is None or info is None or entry.kind is not EntryKind.FILE:
            return None
        return self._read_info(path, info, limit=info.file_size)

    def close(self) -> None:
        self._zip.close()


def _normalize_zip_path(name: str) -> str | None:
    """Turn a zip entry name into a clean relative path, or None if unsafe."""
    name = name.replace("\\", "/")
    if name.startswith("/") or _has_drive(name):
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


class NotScannable(Exception):
    """The target isn't a folder or a zip dontrun can open."""


def open_tree(target: Path, limits: Limits = Limits()) -> DirTree | ZipTree:
    if target.is_symlink():
        raise NotScannable(f"{target} is a symlink; pass the real path")
    if target.is_dir():
        return DirTree(target, limits)
    if target.is_file():
        if not zipfile.is_zipfile(target):
            raise NotScannable(f"{target} is not a folder or a zip file")
        try:
            return ZipTree(target, limits)
        except zipfile.BadZipFile as err:
            raise NotScannable(f"{target}: {err}") from err
    raise NotScannable(f"{target} does not exist")
