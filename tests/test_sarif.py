import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from dontrun import cli
from dontrun.finding import Finding, Severity
from dontrun.rules import RULES
from dontrun.sarif import to_sarif

SCHEMA = json.loads(
    (Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)


VALIDATOR: Any = jsonschema.Draft4Validator(SCHEMA)


def validate(doc: Any) -> None:
    VALIDATOR.validate(doc)


def sarif(findings: list[Finding], refs: list[str] | None = None) -> Any:
    doc = json.loads(to_sarif(findings, refs))
    validate(doc)
    return doc


def only_run(doc: Any) -> Any:
    assert len(doc["runs"]) == 1
    return doc["runs"][0]


def results(doc: Any) -> Any:
    return only_run(doc)["results"]


def test_empty_scan_is_valid() -> None:
    doc = sarif([])
    assert doc["version"] == "2.1.0"
    assert results(doc) == []


def test_every_rule_is_listed_with_its_index() -> None:
    doc = sarif(
        [Finding(Severity.WARNING, "npm-install-script", "package.json", "runs on install", 3)]
    )
    rules = only_run(doc)["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == list(RULES)
    result = results(doc)[0]
    assert rules[result["ruleIndex"]]["id"] == "npm-install-script"


def test_levels_and_security_severity() -> None:
    doc = sarif(
        [
            Finding(Severity.CRITICAL, "git-hook", ".git/hooks/pre-commit", "runs on commit", 2),
            Finding(Severity.WARNING, "npm-install-script", "package.json", "runs on install", 3),
        ]
    )
    assert [r["level"] for r in results(doc)] == ["error", "warning"]
    rules = {r["id"]: r for r in only_run(doc)["tool"]["driver"]["rules"]}
    assert rules["git-hook"]["properties"]["security-severity"] == "9.0"
    assert rules["git-hook"]["helpUri"].endswith("docs/rules.md#git-hook")


def test_location_line_and_snippet() -> None:
    finding = Finding(
        Severity.CRITICAL, "git-hook", "my app/.git/hooks/pre-commit", "x", 4, "curl ..."
    )
    location = results(sarif([finding]))[0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "my%20app/.git/hooks/pre-commit"
    assert location["region"] == {"startLine": 4, "snippet": {"text": "curl ..."}}


def test_whole_file_finding_points_at_line_one() -> None:
    finding = Finding(Severity.CRITICAL, "pnpmfile", ".pnpmfile.cjs", "runs on install")
    region = results(sarif([finding]))[0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 1}


def test_branch_findings_name_their_branches() -> None:
    finding = Finding(
        Severity.CRITICAL, "git-hook", ".githooks/pre-commit", "runs on commit", 1, refs=("dev",)
    )
    result = results(sarif([finding], ["dev", "main"]))[0]
    assert "on branches and tags dev" in result["message"]["text"]
    assert result["properties"] == {"refs": ["dev"]}
    assert only_run(sarif([], ["dev", "main"]))["properties"] == {"refsScanned": ["dev", "main"]}


def test_fingerprints_are_stable_and_distinct() -> None:
    a = Finding(Severity.WARNING, "npm-install-script", "package.json", "x", 3, "node a.js")
    b = Finding(Severity.WARNING, "npm-install-script", "package.json", "x", 9, "node a.js")
    c = Finding(Severity.WARNING, "npm-install-script", "package.json", "x", 3, "node b.js")
    prints = [r["partialFingerprints"] for r in results(sarif([a, b, c]))]
    assert prints[0] == prints[1]  # a moved line keeps its alert
    assert prints[0] != prints[2]


def test_cli_demo_sarif(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.run(["demo", "--sarif"]) == 2
    doc = json.loads(capsys.readouterr().out)
    validate(doc)
    assert {r["ruleId"] for r in results(doc)} == {"git-hook"}


def test_cli_rejects_json_and_sarif_together(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as err:
        cli.run([str(tmp_path), "--json", "--sarif"])
    assert err.value.code == 3
