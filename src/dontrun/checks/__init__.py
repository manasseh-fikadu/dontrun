"""The check registry and the scan entry point."""

from collections.abc import Callable, Iterable

from dontrun.checks import ai_agents, editors, git_config, git_files, git_hooks, javascript, python
from dontrun.checks._common import is_vendored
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
    python.check,
)


def scan(tree: FileTree) -> list[Finding]:
    """Run every check and return all findings, most severe first."""
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(tree))
    findings.extend(i for i in tree.issues if not _is_noise(i))
    return sorted(set(findings), key=Finding.sort_key)


# Build output and caches: big files here are expected and never config.
_CACHE_DIRS = frozenset(
    {".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".parcel-cache", "target", ".venv"}
)


def _is_noise(issue: Finding) -> bool:
    if issue.rule_id != "file-too-large":
        return False
    parts = issue.path.split("/")[:-1]
    return is_vendored(issue.path) or any(p in _CACHE_DIRS for p in parts)
