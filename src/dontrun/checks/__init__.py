"""The check registry and the scan entry point."""

from collections.abc import Callable, Iterable

from dontrun.checks import git_config, git_hooks
from dontrun.finding import Finding
from dontrun.tree import FileTree

Check = Callable[[FileTree], Iterable[Finding]]

CHECKS: tuple[Check, ...] = (
    git_hooks.check,
    git_config.check,
)


def scan(tree: FileTree) -> list[Finding]:
    """Run every check and return all findings, most severe first."""
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(tree))
    findings.extend(tree.issues)
    return sorted(set(findings), key=Finding.sort_key)
