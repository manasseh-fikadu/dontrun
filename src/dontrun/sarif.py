"""SARIF 2.1.0 output, for GitHub code scanning and other tools that read it.

Every dontrun rule becomes a SARIF rule, so a viewer can show the rule's text
next to each alert. Critical findings are errors and warnings are warnings.
GitHub ranks security alerts by the rule's `security-severity` property.

Code scanning only shows files from the branch it scanned. A finding that is
only on other branches keeps its path, and its message names the branches.
"""

import hashlib
import json
from urllib.parse import quote

from dontrun import __version__
from dontrun.finding import Finding
from dontrun.rules import RULES, Rule, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
REPO = "https://github.com/wubeZ/dontrun"
RULES_DOC = f"{REPO}/blob/main/docs/rules.md"

_LEVEL = {Severity.CRITICAL: "error", Severity.WARNING: "warning"}
# GitHub maps 9.0 and above to critical and 4.0 to 6.9 to medium.
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.0", Severity.WARNING: "5.0"}
_MAX_REFS_SHOWN = 5


def _rule(rule: Rule) -> dict[str, object]:
    top = max(rule.severities)
    return {
        "id": rule.id,
        "name": "".join(part.capitalize() for part in rule.id.split("-")),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.why},
        "help": {"text": f"{rule.why}\n\nWhat to do: {rule.fix}"},
        "helpUri": f"{RULES_DOC}#{rule.id}",
        "defaultConfiguration": {"level": _LEVEL[top]},
        "properties": {
            "tags": ["security", rule.area.lower()],
            "security-severity": _SECURITY_SEVERITY[top],
        },
    }


def _message(finding: Finding) -> str:
    if not finding.refs:
        return finding.message
    shown = ", ".join(finding.refs[:_MAX_REFS_SHOWN])
    more = len(finding.refs) - _MAX_REFS_SHOWN
    if more > 0:
        shown += f" and {more} more"
    return f"{finding.message} (on branches and tags {shown}, not in the files as given)"


def _fingerprint(finding: Finding) -> str:
    key = "\0".join([finding.rule_id, finding.path, finding.snippet or "", ",".join(finding.refs)])
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def _result(finding: Finding, rule_index: dict[str, int]) -> dict[str, object]:
    region: dict[str, object] = {"startLine": finding.line or 1}
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}
    result: dict[str, object] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index[finding.rule_id],
        "level": _LEVEL[finding.severity],
        "message": {"text": _message(finding)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": quote(finding.path, safe="/"),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {"dontrun/v1": _fingerprint(finding)},
    }
    if finding.refs:
        result["properties"] = {"refs": list(finding.refs)}
    return result


def to_sarif(findings: list[Finding], refs_scanned: list[str] | None = None) -> str:
    rules = list(RULES.values())
    rule_index = {rule.id: i for i, rule in enumerate(rules)}
    run: dict[str, object] = {
        "tool": {
            "driver": {
                "name": "dontrun",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": REPO,
                "rules": [_rule(rule) for rule in rules],
            }
        },
        "results": [_result(f, rule_index) for f in findings],
        "columnKind": "unicodeCodePoints",
        "properties": {"refsScanned": refs_scanned or []},
    }
    return json.dumps(
        {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]},
        indent=2,
    )
