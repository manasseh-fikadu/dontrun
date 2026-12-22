"""Scan the files as given, then every branch and tag of each repo inside them."""

from dataclasses import dataclass, field, replace

from dontrun.checks import scan
from dontrun.checks._git import git_dirs, work_tree
from dontrun.finding import Finding, Severity
from dontrun.gitobjects import (
    BudgetExceeded,
    GitReadError,
    ObjectReader,
    Ref,
    peel_to_commit,
    read_refs,
)
from dontrun.reftree import RefTree
from dontrun.tree import FileTree, Limits

MAX_REFS = 200

_Key = tuple[Severity, str, str, int | None, str, str | None]
_RefKey = tuple[Severity, str, str, str]


@dataclass
class ScanResult:
    findings: list[Finding]
    refs_scanned: list[str] = field(default_factory=lambda: list[str]())


def _key(f: Finding) -> _Key:
    return (f.severity, f.rule_id, f.path, f.line, f.message, f.snippet)


def scan_all(tree: FileTree, limits: Limits, branches: bool = True) -> ScanResult:
    findings = scan(tree)
    if not branches:
        return ScanResult(findings)

    # A finding already in the working tree isn't repeated for each branch
    # that has it too. What's left is what a checkout would bring in.
    seen = {_key(f) for f in findings}
    # Branch-only findings are merged when they differ only in line or
    # snippet: old tags of one file otherwise repeat the same warning dozens
    # of times. The line and snippet shown are from the first ref.
    on_refs: dict[_RefKey, tuple[Finding, list[str]]] = {}
    scanned: list[str] = []

    repos = git_dirs(tree)
    for git_dir in repos:
        reader = ObjectReader(tree, git_dir, limits.max_file_size, limits.max_total_size)
        refs = sorted(read_refs(tree, git_dir).items())
        if len(refs) > MAX_REFS:
            findings.append(
                Finding(
                    Severity.WARNING,
                    "git-too-many-refs",
                    git_dir,
                    f"repo has {len(refs)} branches and tags; only the first {MAX_REFS} "
                    "were scanned",
                )
            )
            refs = refs[:MAX_REFS]
        # Findings per commit tree, since many refs often share one.
        by_tree: dict[str, list[Finding]] = {}
        nested = work_tree(git_dir)
        for name, sha in refs:
            label = Ref(name, sha).short
            if len(repos) > 1:
                label = f"{nested.rstrip('/') or '.'}: {label}"
            try:
                commit = peel_to_commit(reader, sha)
                if commit is None:
                    continue
                ref_tree = RefTree(reader, commit, nested, label, limits)
            except BudgetExceeded:
                findings.append(_budget_finding(git_dir, label))
                break
            except GitReadError as err:
                findings.append(
                    Finding(
                        Severity.WARNING,
                        "git-ref-unreadable",
                        git_dir,
                        f"couldn't read {label}: {err}",
                    )
                )
                continue
            scanned.append(label)
            if ref_tree.tree_id not in by_tree:
                by_tree[ref_tree.tree_id] = scan(ref_tree)
            if ref_tree.truncated:
                findings.append(_budget_finding(git_dir, label))
            for f in by_tree[ref_tree.tree_id]:
                if _key(f) in seen:
                    continue
                labels = on_refs.setdefault((f.severity, f.rule_id, f.path, f.message), (f, []))[1]
                if label not in labels:
                    labels.append(label)
            if ref_tree.truncated:
                break

    findings += [replace(f, refs=tuple(labels)) for f, labels in on_refs.values()]
    return ScanResult(sorted(findings, key=Finding.sort_key), scanned)


def _budget_finding(git_dir: str, label: str) -> Finding:
    return Finding(
        Severity.WARNING,
        "git-budget-exhausted",
        git_dir,
        f"stopped at {label}: unpacking git objects reached the total size limit, so it and "
        "the branches after it were scanned in part or not at all",
    )
