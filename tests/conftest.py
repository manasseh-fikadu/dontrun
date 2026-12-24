import json
import shutil
import stat
import zipfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from dulwich.index import commit_tree
from dulwich.objects import Blob, Commit, ObjectID
from dulwich.refs import Ref
from dulwich.repo import Repo

from dontrun.cli import run

FIXTURE = Path(__file__).parent / "fixtures" / "upwork_defanged"


def files_under(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def commit_files(
    repo_path: Path,
    files: dict[str, bytes],
    *,
    branch: str,
    parents: list[ObjectID] | None = None,
    symlinks: dict[str, str] | None = None,
) -> ObjectID:
    """Write a commit straight into the object store and point `branch` at it.

    This builds blob, tree and commit objects by hand. It never calls
    dulwich's commit functions, which would run the repo's hooks.
    """
    repo = Repo(str(repo_path))
    entries: list[tuple[bytes, ObjectID, int]] = []
    for path, data in files.items():
        blob = Blob.from_string(data)
        repo.object_store.add_object(blob)
        entries.append((path.encode(), blob.id, 0o100644))
    for path, target in (symlinks or {}).items():
        blob = Blob.from_string(target.encode())
        repo.object_store.add_object(blob)
        entries.append((path.encode(), blob.id, 0o120000))
    commit = Commit()
    commit.tree = commit_tree(repo.object_store, entries)
    commit.parents = parents or []
    commit.author = commit.committer = b"Fixture <fixture@example.com>"
    commit.author_time = commit.commit_time = 1766400000
    commit.author_timezone = commit.commit_timezone = 0
    commit.message = b"fixture commit\n"
    repo.object_store.add_object(commit)
    repo.refs[Ref(f"refs/heads/{branch}".encode())] = commit.id
    repo.close()
    return commit.id


def build_repo(dest: Path, *, with_hooks: bool) -> Path:
    """Copy the fixture project to `dest` and give it a real `.git` folder.

    Like the original sample: `main` has an empty Assessment.md, and the
    brief is only on the `assessment` branch.
    """
    shutil.copytree(FIXTURE / "project", dest)
    Repo.init(str(dest)).close()
    main_files = files_under(FIXTURE / "project")
    main = commit_files(dest, main_files, branch="main")
    branch_files = main_files | files_under(FIXTURE / "branches" / "assessment")
    commit_files(dest, branch_files, branch="assessment", parents=[main])
    (dest / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    # Hooks go in last, after every commit is written.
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


def write_files(root: Path, files: Mapping[str, str | bytes]) -> Path:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
    return root
