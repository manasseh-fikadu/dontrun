"""Read refs and objects from a `.git` folder through a FileTree.

This never runs git and never uses dulwich's repo or porcelain code, which can
run hooks. dulwich parses pack indexes, commits, trees and tags. Everything
that could blow up in size (zlib streams, delta chains) is decoded here with
hard limits, because a hostile pack can declare a 10 GB object in a few bytes.
Every object's SHA-1 is checked, so a forged store can't build cycles.
"""

import hashlib
import io
import posixpath
import zlib
from dataclasses import dataclass
from typing import Any

from dulwich.object_format import SHA1
from dulwich.objects import Commit, ObjectID, ShaFile, Tag, Tree
from dulwich.pack import PackIndex, load_pack_index_file

from dontrun.tree import FileTree

TYPE_NAMES = {1: b"commit", 2: b"tree", 3: b"blob", 4: b"tag"}
_TYPE_NUMS = {v: k for k, v in TYPE_NAMES.items()}
_OFS_DELTA, _REF_DELTA = 6, 7
MAX_DELTA_DEPTH = 64
MAX_TAG_DEPTH = 10


class GitReadError(Exception):
    """An object is missing, corrupt, or over a size limit."""


class BudgetExceeded(GitReadError):
    """Unpacking reached the total size limit; later reads will fail too."""


@dataclass(frozen=True, slots=True)
class Ref:
    name: str  # full name, such as refs/heads/main
    commit: str  # hex SHA-1 of the commit it points to, after peeling tags

    @property
    def short(self) -> str:
        for prefix, label in (
            ("refs/heads/", ""),
            ("refs/remotes/", ""),
            ("refs/tags/", "tag "),
        ):
            if self.name.startswith(prefix):
                return label + self.name[len(prefix) :]
        return self.name


class _Pack:
    def __init__(self, index: PackIndex, data: bytes) -> None:
        self.index = index
        self.data = memoryview(data)


class ObjectReader:
    """Look up git objects by SHA-1 in loose files and packs, with size limits."""

    def __init__(self, tree: FileTree, git_dir: str, max_object: int, max_total: int) -> None:
        self._tree = tree
        self._git_dir = git_dir
        self._max_object = max_object
        self._budget = max_total
        self._packs: list[_Pack] | None = None
        self._cache: dict[tuple[int, int], tuple[int, bytes]] = {}
        # Content-check results by blob id, shared by every ref of this repo.
        self.content_memo: dict[str, list[Any]] = {}

    # ---- public

    def get(self, sha: str) -> tuple[int, bytes]:
        """Return (type number, content) for a hex SHA-1."""
        return self._get(sha, 0)

    def _get(self, sha: str, depth: int) -> tuple[int, bytes]:
        # depth counts delta hops across lookups by SHA too, so a cycle of
        # REF_DELTA entries ends instead of recursing forever.
        if depth > MAX_DELTA_DEPTH:
            raise GitReadError("delta chain too deep")
        loose = f"{self._git_dir}/objects/{sha[:2]}/{sha[2:]}"
        if loose in self._tree.entries:
            type_num, data = self._read_loose(loose)
        else:
            type_num, data = self._read_packed(sha, depth)
        if _object_sha(type_num, data) != sha:
            raise GitReadError(f"object {sha} doesn't match its hash")
        return type_num, data

    def parse(self, sha: str, expected: type[ShaFile] | None = None) -> ShaFile:
        type_num, data = self.get(sha)
        cls = {1: Commit, 2: Tree, 4: Tag}.get(type_num)
        if cls is None or (expected is not None and cls is not expected):
            raise GitReadError(f"object {sha} is a {TYPE_NAMES.get(type_num, b'?').decode()}")
        try:
            return cls.from_raw_string(type_num, data)
        except Exception as err:  # dulwich raises ObjectFormatException and friends
            raise GitReadError(f"object {sha} is malformed: {err}") from err

    # ---- loose objects

    def _read_loose(self, path: str) -> tuple[int, bytes]:
        raw = self._tree.read(path)
        if raw is None:
            raise GitReadError(f"can't read {path}")
        data = self._inflate(memoryview(raw), self._max_object + 64)
        header, sep, body = data.partition(b"\0")
        kind, _, size = header.partition(b" ")
        if not sep or kind not in _TYPE_NUMS or not size.isdigit() or int(size) != len(body):
            raise GitReadError(f"{path} isn't a valid loose object")
        return _TYPE_NUMS[kind], body

    # ---- packs

    def _load_packs(self) -> list[_Pack]:
        if self._packs is not None:
            return self._packs
        packs: list[_Pack] = []
        folder = f"{self._git_dir}/objects/pack/"
        for path in sorted(self._tree.entries):
            if not (path.startswith(folder) and path.endswith(".idx")):
                continue
            idx_raw = self._tree.read(path)
            pack_raw = self._tree.read(path[: -len(".idx")] + ".pack")
            if idx_raw is None or pack_raw is None:
                continue
            try:
                index = load_pack_index_file(path, io.BytesIO(idx_raw), SHA1)
            except Exception as err:
                raise GitReadError(f"{path} isn't a valid pack index: {err}") from err
            if pack_raw[:4] != b"PACK":
                raise GitReadError(f"{path[:-4]}.pack isn't a pack file")
            packs.append(_Pack(index, pack_raw))
        self._packs = packs
        return packs

    def _read_packed(self, sha: str, depth: int) -> tuple[int, bytes]:
        for pack in self._load_packs():
            try:
                offset = pack.index.object_offset(ObjectID(sha.encode()))
            except KeyError:
                continue
            return self._unpack_at(pack, offset, depth)
        raise GitReadError(f"object {sha} not found")

    def _unpack_at(self, pack: _Pack, offset: int, depth: int) -> tuple[int, bytes]:
        key = (id(pack), offset)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        if depth > MAX_DELTA_DEPTH:
            raise GitReadError("delta chain too deep")
        data = pack.data
        if offset >= len(data):
            raise GitReadError("pack offset out of range")

        pos = offset
        c = data[pos]
        pos += 1
        type_num = (c >> 4) & 7
        size = c & 15
        shift = 4
        while c & 0x80:
            if pos >= len(data) or shift > 63:
                raise GitReadError("bad pack entry header")
            c = data[pos]
            pos += 1
            size |= (c & 0x7F) << shift
            shift += 7

        if type_num == _OFS_DELTA:
            c = data[pos]
            pos += 1
            back = c & 0x7F
            while c & 0x80:
                c = data[pos]
                pos += 1
                back = ((back + 1) << 7) | (c & 0x7F)
            if back <= 0 or back > offset:
                raise GitReadError("bad delta base offset")
            base_type, base = self._unpack_at(pack, offset - back, depth + 1)
        elif type_num == _REF_DELTA:
            base_sha = bytes(data[pos : pos + 20]).hex()
            pos += 20
            base_type, base = self._get(base_sha, depth + 1)
        elif type_num in TYPE_NAMES:
            base_type, base = type_num, b""
        else:
            raise GitReadError(f"unknown pack object type {type_num}")

        if size > self._max_object and type_num in TYPE_NAMES:
            raise GitReadError(f"object of {size} bytes is over the size limit")
        body = self._inflate(data[pos:], size if type_num in TYPE_NAMES else self._max_object)
        if type_num in TYPE_NAMES:
            if len(body) != size:
                raise GitReadError("pack entry size mismatch")
            result = (type_num, body)
        else:
            result = (base_type, apply_delta(base, body, self._max_object))
            self._spend(len(result[1]))
        self._cache[key] = result
        return result

    # ---- shared

    def _inflate(self, compressed: memoryview, limit: int) -> bytes:
        try:
            d = zlib.decompressobj()
            out = d.decompress(compressed, limit + 1)
        except zlib.error as err:
            raise GitReadError(f"corrupt zlib data: {err}") from err
        if len(out) > limit:
            raise GitReadError("object unpacks past the size limit")
        self._spend(len(out))
        return out

    def _spend(self, size: int) -> None:
        self._budget -= size
        if self._budget < 0:
            raise BudgetExceeded("git objects unpack past the total size limit")


def apply_delta(base: bytes, delta: bytes, limit: int) -> bytes:
    """Apply a git delta, refusing any output bigger than `limit`."""
    pos = 0

    def varint() -> int:
        nonlocal pos
        value = shift = 0
        while True:
            if pos >= len(delta):
                raise GitReadError("truncated delta")
            c = delta[pos]
            pos += 1
            value |= (c & 0x7F) << shift
            shift += 7
            if not c & 0x80:
                return value

    if varint() != len(base):
        raise GitReadError("delta base size mismatch")
    target = varint()
    if target > limit:
        raise GitReadError(f"delta result of {target} bytes is over the size limit")
    out = bytearray()
    while pos < len(delta):
        op = delta[pos]
        pos += 1
        if op & 0x80:
            start = length = 0
            for i in range(4):
                if op & (1 << i):
                    start |= delta[pos] << (8 * i)
                    pos += 1
            for i in range(3):
                if op & (1 << (4 + i)):
                    length |= delta[pos] << (8 * i)
                    pos += 1
            length = length or 0x10000
            if start + length > len(base):
                raise GitReadError("delta copies past the end of its base")
            out += base[start : start + length]
        elif op:
            out += delta[pos : pos + op]
            pos += op
        else:
            raise GitReadError("delta has a reserved opcode")
        if len(out) > target:
            raise GitReadError("delta writes past its declared size")
    if len(out) != target:
        raise GitReadError("delta result size mismatch")
    return bytes(out)


def _object_sha(type_num: int, data: bytes) -> str:
    header = TYPE_NAMES[type_num] + b" " + str(len(data)).encode() + b"\0"
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


def read_refs(tree: FileTree, git_dir: str) -> dict[str, str]:
    """Map every ref name to the hex SHA-1 it names, from loose refs and packed-refs.

    Symbolic refs (`ref: refs/heads/main`) are left out; the ref they name is
    already listed. A detached HEAD shows up as "HEAD".
    """
    refs: dict[str, str] = {}
    packed = f"{git_dir}/packed-refs"
    if packed in tree.entries:
        for line in _text(tree, packed).splitlines():
            parts = line.split()
            if len(parts) == 2 and _is_sha(parts[0]) and parts[1].startswith("refs/"):
                refs[parts[1]] = parts[0]
    # Loose refs override packed ones, as in git.
    prefix = f"{git_dir}/refs/"
    for path in tree.entries:
        if path.startswith(prefix):
            value = _text(tree, path).strip()
            name = posixpath.join("refs", path[len(prefix) :])
            if _is_sha(value):
                refs[name] = value
    head = f"{git_dir}/HEAD"
    if head in tree.entries and _is_sha(value := _text(tree, head).strip()):
        refs["HEAD"] = value
    return refs


def peel_to_commit(reader: ObjectReader, sha: str) -> str | None:
    """Follow annotated tags to a commit. None if the ref names a tree or blob."""
    for _ in range(MAX_TAG_DEPTH):
        type_num, _data = reader.get(sha)
        if type_num == 1:
            return sha
        if type_num != 4:
            return None
        tag = reader.parse(sha, Tag)
        assert isinstance(tag, Tag)
        sha = tag.object[1].decode()
    raise GitReadError("tag chain too long")


def _text(tree: FileTree, path: str) -> str:
    data = tree.read(path)
    return data.decode("utf-8", errors="replace") if data is not None else ""


def _is_sha(value: str) -> bool:
    return len(value) == 40 and all(c in "0123456789abcdef" for c in value)
