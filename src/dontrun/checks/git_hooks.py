"""Hooks in `.git/hooks`: scripts git runs on its own during normal commands."""

import re
from collections.abc import Iterator

from dontrun.checks._git import children, git_dirs
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import EntryKind, FileTree, read_text

_COMMIT = "on git commit"
_PUSH_RECEIVE = "when someone pushes to this repo"

# From githooks(5). The value finishes "git runs this hook ...".
HOOK_TRIGGERS: dict[str, str] = {
    "applypatch-msg": "on git am",
    "pre-applypatch": "on git am",
    "post-applypatch": "on git am",
    "pre-commit": _COMMIT,
    "pre-merge-commit": "on git merge",
    "prepare-commit-msg": _COMMIT,
    "commit-msg": _COMMIT,
    "post-commit": _COMMIT,
    "pre-rebase": "on git rebase",
    "post-checkout": "on git checkout and git switch",
    "post-merge": "on git merge and git pull",
    "pre-push": "on git push",
    "pre-receive": _PUSH_RECEIVE,
    "update": _PUSH_RECEIVE,
    "proc-receive": _PUSH_RECEIVE,
    "post-receive": _PUSH_RECEIVE,
    "post-update": _PUSH_RECEIVE,
    "reference-transaction": "whenever a ref changes: commit, checkout, fetch and more",
    "push-to-checkout": _PUSH_RECEIVE,
    "pre-auto-gc": "on git gc --auto, which commit, merge and fetch start",
    "post-rewrite": "on git commit --amend and git rebase",
    "sendemail-validate": "on git send-email",
    "fsmonitor-watchman": "on git status and most other commands, if core.fsmonitor names it",
    "post-index-change": "whenever git writes the index: status, add, checkout and more",
    "p4-changelist": "on git p4 submit",
    "p4-prepare-changelist": "on git p4 submit",
    "p4-post-changelist": "on git p4 submit",
    "p4-pre-submit": "on git p4 submit",
}

# Lines that fetch or decode something are more telling than the shebang.
_SUSPICIOUS_LINE = re.compile(
    r"curl|wget|Invoke-WebRequest|\biwr\b|Invoke-Expression|\biex\b|https?://|base64|\beval\b|"
    r"\|\s*(ba|z|da)?sh\b|cmd(\.exe)?\b|powershell|python[0-9.]*\s+-c|\bnode\s+-e",
    re.IGNORECASE,
)


def check(tree: FileTree) -> Iterator[Finding]:
    for git_dir in git_dirs(tree):
        for path in children(tree, f"{git_dir}/hooks"):
            name = path.rsplit("/", 1)[1]
            if name.endswith(".sample"):
                continue  # git never runs *.sample files
            yield _hook_finding(tree, path, name)


def _hook_finding(tree: FileTree, path: str, name: str) -> Finding:
    entry = tree.entries[path]
    trigger = HOOK_TRIGGERS.get(name)

    if entry.kind is EntryKind.SYMLINK:
        line, snippet = None, f"symlink to {entry.link_target}"
    else:
        line, snippet = _pick_line(read_text(tree, path))

    if trigger is None:
        return Finding(
            Severity.WARNING,
            "git-hook-unknown",
            path,
            "file in the hooks folder with a name git doesn't run; "
            "check whether another hook calls it",
            line,
            snippet,
        )
    return Finding(
        Severity.CRITICAL,
        "git-hook",
        path,
        f"git runs this hook {trigger}",
        line,
        snippet,
    )


def _pick_line(text: str | None) -> tuple[int | None, str | None]:
    """Choose the line to show: the first suspicious one, else the first command."""
    if not text:
        return None, None
    first_command: tuple[int, str] | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _SUSPICIOUS_LINE.search(stripped):
            return number, make_snippet(stripped)
        if first_command is None:
            first_command = (number, make_snippet(stripped))
    if first_command is None:
        return None, None
    return first_command
