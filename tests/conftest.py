import json
import shutil
import stat
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from dulwich.repo import Repo

from dontrun.cli import run

FIXTURE = Path(__file__).parent / "fixtures" / "upwork_defanged"


def build_repo(dest: Path, *, with_hooks: bool) -> Path:
    """Copy the fixture project to `dest` and give it a real `.git` folder."""
    shutil.copytree(FIXTURE / "project", dest)
    Repo.init(str(dest)).close()
    hooks = dest / ".git" / "hooks"
    hooks.mkdir(exist_ok=True)
    for hook in sorted((FIXTURE / "hooks").iterdir()):
        if with_hooks or hook.name.endswith(".sample"):
            target = hooks / hook.name
            shutil.copyfile(hook, target)
            target.chmod(0o755)
    return dest


def zip_folder(src: Path, dest: Path, prefix: str = "") -> Path:
    """Zip `src` with Unix modes and symlinks kept, the way macOS and Linux zip do."""
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src.rglob("*")):
            name = prefix + path.relative_to(src).as_posix()
            st = path.lstat()
            if stat.S_ISDIR(st.st_mode):
                continue
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (st.st_mode & 0xFFFF) << 16
            if stat.S_ISLNK(st.st_mode):
                zf.writestr(info, str(path.readlink()))
            else:
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, path.read_bytes())
    return dest


@pytest.fixture
def upwork_repo(tmp_path: Path) -> Path:
    """The defanged Upwork sample as a folder, wrapped in `Python/` like the original zip."""
    return build_repo(tmp_path / "Python", with_hooks=True)


@pytest.fixture
def upwork_zip(tmp_path: Path) -> Path:
    repo = build_repo(tmp_path / "src" / "Python", with_hooks=True)
    return zip_folder(repo.parent, tmp_path / "Python.zip")


@pytest.fixture
def clean_repo(tmp_path: Path) -> Path:
    return build_repo(tmp_path / "clean", with_hooks=False)


Scan = Callable[..., tuple[int, dict[str, Any]]]


@pytest.fixture
def scan_json(capsys: pytest.CaptureFixture[str]) -> Scan:
    """Run the CLI with --json and return (exit code, parsed report)."""

    def _scan(target: Path, *extra: str) -> tuple[int, dict[str, Any]]:
        code = run([str(target), "--json", *extra])
        report: dict[str, Any] = json.loads(capsys.readouterr().out)
        return code, report

    return _scan


def rules(report: dict[str, Any]) -> set[tuple[str, str, str]]:
    """(severity, rule_id, path) for each finding, for easy assertions."""
    return {(f["severity"], f["rule_id"], f["path"]) for f in report["findings"]}


def write_files(root: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    return root
