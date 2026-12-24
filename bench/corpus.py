"""Fetch the public repos the benchmark scans, pinned so every run sees the same files.

uv run python bench/corpus.py ~/.cache/dontrun-bench
"""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Name: repo, commit, and the tags to keep.
REPOS = {
    "flask": ("pallets/flask", "49943b5a94413a530761350f04e896f76e8d620e", "3.*"),
    "express": ("expressjs/express", "43fca52d28a422c8be48fd489cbd4f2d6152bab6", "v5.*"),
    "vite": ("vitejs/vite", "532716776412666f8f05de6c87fd114fe9241bf0", ""),
}


def git(folder: Path, *args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(folder), *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def fetch(root: Path, name: str) -> None:
    repo, commit, tags = REPOS[name]
    folder = root / name
    if not folder.exists():
        folder.mkdir(parents=True)
        git(folder, "init", "-q", "-b", "main")
        git(folder, "remote", "add", "origin", f"https://github.com/{repo}")
        git(folder, "fetch", "-q", "--tags", "origin", commit)
        git(folder, "reset", "-q", "--hard", commit)
        # Tags newer than the pinned commit would change the result later.
        merged = set(git(folder, "tag", "--merged", commit, "--list", tags).split())
        extra = [t for t in git(folder, "tag").split() if t not in merged]
        if extra:
            git(folder, "tag", "-d", *extra)
        git(folder, "gc", "-q", "--prune=now")
    archive = root / f"{name}.zip"
    if not archive.exists():
        git(folder, "archive", "--format=zip", f"--prefix={name}/", "-o", str(archive), commit)
    print(
        f"{name}: {len(git(folder, 'ls-files').split())} files, "
        f"{len(git(folder, 'tag').split())} tags"
    )


if __name__ == "__main__":
    target = Path(sys.argv[1]).expanduser()
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda name: fetch(target, name), REPOS))
