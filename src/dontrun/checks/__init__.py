"""The check registry and the scan entry point."""

from collections.abc import Callable, Iterable

from dontrun.checks import (
    ai_agents,
    content,
    editors,
    git_config,
    git_files,
    git_hooks,
    javascript,
    npm_packages,
    python,
    shell_env,
)
from dontrun.checks._common import CACHE_DIRS, is_vendored
from dontrun.finding import Finding
from dontrun.tree import FileTree

Check = Callable[[FileTree], Iterable[Finding]]

CHECKS: tuple[Check, ...] = (
    git_hooks.check,
    git_config.check,
    git_files.check,
    editors.check,
    ai_agents.check,
    javascript.check,
    npm_packages.check,
    python.check,
    shell_env.check,
    content.check,
)


def scan(tree: FileTree) -> list[Finding]:
    """Run every check and return all findings, most severe first."""
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(tree))
    # A file a specific check already reported doesn't also get the generic
    # content findings, which would repeat the same line. Indicators and
    # fake file types still show, since they add something new.
    specific = {f.path for f in findings if not f.rule_id.startswith("content-")}
    findings = [
        f for f in findings if not (f.rule_id.startswith("content-") and f.path in specific)
    ]
    findings.extend(i for i in tree.issues if not _is_noise(i))
    return sorted(set(findings), key=Finding.sort_key)


def _is_noise(issue: Finding) -> bool:
    if issue.rule_id != "file-too-large":
        return False
    parts = issue.path.split("/")[:-1]
    return is_vendored(issue.path) or any(p in CACHE_DIRS for p in parts)
