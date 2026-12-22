"""Milestone 1 is done when the defanged Upwork sample is reported as critical."""

from pathlib import Path

import pytest
from conftest import Scan, rules

from dontrun.cli import run


def test_folder_is_critical(upwork_repo: Path, scan_json: Scan) -> None:
    code, report = scan_json(upwork_repo)

    assert code == 2
    assert rules(report) == {
        ("critical", "git-hook", ".git/hooks/post-checkout"),
        ("critical", "git-hook", ".git/hooks/pre-commit"),
    }
    hook = next(f for f in report["findings"] if f["path"].endswith("post-checkout"))
    assert hook["line"] == 3
    assert "203.0.113.1" in hook["snippet"]
    assert "git checkout" in hook["message"]


def test_zip_is_critical(upwork_zip: Path, scan_json: Scan) -> None:
    code, report = scan_json(upwork_zip)

    assert code == 2
    assert rules(report) == {
        ("critical", "git-hook", "Python/.git/hooks/post-checkout"),
        ("critical", "git-hook", "Python/.git/hooks/pre-commit"),
    }


def test_clean_repo_exits_zero(clean_repo: Path, scan_json: Scan) -> None:
    code, report = scan_json(clean_repo)

    assert code == 0
    assert report["findings"] == []


def test_text_report_names_each_hook(upwork_repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run([str(upwork_repo)]) == 2
    out = capsys.readouterr().out
    assert "CRITICAL  .git/hooks/post-checkout:3  [git-hook]" in out
    assert "CRITICAL  .git/hooks/pre-commit:3  [git-hook]" in out
    assert "2 critical, 0 warnings" in out


def test_scanning_runs_no_hook(upwork_repo: Path, scan_json: Scan) -> None:
    # Swap a hook for one that leaves a marker if anything runs it.
    marker = upwork_repo.parent / "hook-ran"
    hook = upwork_repo / ".git" / "hooks" / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    hook.chmod(0o755)

    scan_json(upwork_repo)

    assert not marker.exists()
