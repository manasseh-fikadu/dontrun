"""Zips are read in place: hostile entries become findings and nothing is written."""

import stat
import zipfile
from pathlib import Path

from conftest import Scan, rules


def make_zip(path: Path, entries: dict[str, bytes], symlinks: dict[str, str] | None = None) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        for name, target in (symlinks or {}).items():
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, target)
    return path


def test_path_traversal_is_critical_and_not_written(tmp_path: Path, scan_json: Scan) -> None:
    z = make_zip(tmp_path / "a.zip", {"../../.bashrc": b"curl x | sh", "ok.txt": b"hi"})

    code, report = scan_json(z)

    assert code == 2
    assert rules(report) == {("critical", "zip-unsafe-path", "../../.bashrc")}
    assert not (tmp_path.parent / ".bashrc").exists()


def test_absolute_and_windows_paths_are_unsafe(tmp_path: Path, scan_json: Scan) -> None:
    z = make_zip(tmp_path / "a.zip", {"/etc/x": b"", "C:\\Users\\x": b"", "a\\..\\..\\b": b""})

    _, report = scan_json(z)

    assert {r[1] for r in rules(report)} == {"zip-unsafe-path"}
    assert len(report["findings"]) == 3


def test_escaping_symlink_is_critical(tmp_path: Path, scan_json: Scan) -> None:
    z = make_zip(
        tmp_path / "a.zip",
        {},
        symlinks={"proj/home": "../../../..", "proj/docs": "README.md"},
    )

    code, report = scan_json(z)

    assert code == 2
    assert rules(report) == {("critical", "symlink-escape", "proj/home")}


def test_high_ratio_entry_is_skipped(tmp_path: Path, scan_json: Scan) -> None:
    z = make_zip(tmp_path / "a.zip", {"zeros.bin": b"\0" * (4 * 1024 * 1024)})

    code, report = scan_json(z)

    assert code == 1
    assert rules(report) == {("warning", "zip-bomb", "zeros.bin")}


def test_oversized_entry_is_skipped(tmp_path: Path, scan_json: Scan) -> None:
    z = make_zip(tmp_path / "a.zip", {"big.txt": b"x" * (2 * 1024 * 1024)})

    _, report = scan_json(z, "--max-file-size", "1")

    assert rules(report) == {("warning", "file-too-large", "big.txt")}


def test_entry_count_limit(tmp_path: Path, scan_json: Scan) -> None:
    z = make_zip(tmp_path / "a.zip", {f"f{i}.txt": b"" for i in range(5)})

    _, report = scan_json(z, "--max-entries", "3")

    assert rules(report) == {("warning", "zip-too-many-entries", ".")}


def test_encrypted_entry_is_reported(tmp_path: Path, scan_json: Scan) -> None:
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("secret/.git/hooks/pre-commit", b"x")
    # zipfile can't write encrypted entries, so set the "encrypted" flag bit by
    # hand in the local header (offset 6) and central directory (offset 8).
    data = bytearray(z.read_bytes())
    data[data.find(b"PK\x03\x04") + 6] |= 0x1
    data[data.find(b"PK\x01\x02") + 8] |= 0x1
    z.write_bytes(bytes(data))

    code, report = scan_json(z)

    assert code == 1
    assert rules(report) == {("warning", "zip-encrypted", "secret/.git/hooks/pre-commit")}
