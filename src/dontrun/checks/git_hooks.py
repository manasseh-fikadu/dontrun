"""Hooks in `.git/hooks`: scripts git runs on its own during normal commands."""

from collections.abc import Iterator

from dontrun.checks._common import (
    SUSPICIOUS,
    basename,
    first_suspicious_line,
    is_vendored,
    pick_line,
)
from dontrun.checks._git import children, git_dirs, hooks_path
from dontrun.finding import Finding, Severity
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


def check(tree: FileTree) -> Iterator[Finding]:
    # A normal clone never brings .git/hooks along, so any hook shipped there
    # was put there on purpose: always critical.
    committed: set[str] = set()
    for git_dir in git_dirs(tree):
        for path in children(tree, f"{git_dir}/hooks"):
            name = basename(path)
            if name.endswith(".sample"):
                continue  # git never runs *.sample files
            yield _hook_finding(tree, path, name)
        configured = hooks_path(tree, git_dir)
        if configured is not None:
            committed.add(configured)

    # Hook folders committed to the project (core.hooksPath targets, husky) are
    # normal; report only hooks in them that look like they fetch or decode.
    for path in tree.entries:
        folder = path.rsplit("/", 1)[0] if "/" in path else ""
        is_husky = basename(folder) == ".husky" or folder.endswith(".husky/_")
        if is_husky and not is_vendored(path):
            committed.add(folder)
    for folder in sorted(committed):
        for path in children(tree, folder):
            name = basename(path)
            text = read_text(tree, path) if name in HOOK_TRIGGERS else None
            if text is None or not SUSPICIOUS.search(text):
                continue
            hit = first_suspicious_line(text)
            yield Finding(
                Severity.CRITICAL,
                "git-hook-committed",
                path,
                f"this project installs it as a git hook, which runs {HOOK_TRIGGERS[name]}",
                hit[0] if hit else None,
                hit[1] if hit else None,
            )


def _hook_finding(tree: FileTree, path: str, name: str) -> Finding:
    entry = tree.entries[path]
    trigger = HOOK_TRIGGERS.get(name)

    if entry.kind is EntryKind.SYMLINK:
        line, snippet = None, f"symlink to {entry.link_target}"
    else:
        line, snippet = pick_line(read_text(tree, path))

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
