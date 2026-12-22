"""Text and JSON output.

Paths and snippets come from the scanned files, so text output escapes control
and bidi characters. Otherwise a hostile file could hide a line or rewrite the
terminal with escape codes.
"""

import json
from collections import Counter

from dontrun import __version__
from dontrun.finding import Finding, Severity


def safe(text: str) -> str:
    """Escape every non-printable character, keeping plain spaces."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)


# Bump when a field changes meaning or goes away. docs/schema.json describes it.
SCHEMA_VERSION = 1


def exit_code(findings: list[Finding]) -> int:
    return max((int(f.severity) for f in findings), default=0)


def to_json(target: str, findings: list[Finding], refs_scanned: list[str] | None = None) -> str:
    counts = Counter(f.severity.label for f in findings)
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": "dontrun",
        "version": __version__,
        "target": target,
        "summary": {s.label: counts.get(s.label, 0) for s in Severity},
        "refs_scanned": refs_scanned or [],
        "findings": [
            {
                "severity": f.severity.label,
                "rule_id": f.rule_id,
                "path": f.path,
                "line": f.line,
                "message": f.message,
                "snippet": f.snippet,
                "refs": list(f.refs),
            }
            for f in findings
        ],
    }
    return json.dumps(doc, indent=2)


_COLORS = {Severity.CRITICAL: "\033[1;31m", Severity.WARNING: "\033[33m"}
_RESET = "\033[0m"
_MAX_REFS_SHOWN = 5
_DIM = "\033[2m"


def to_text(
    target: str,
    findings: list[Finding],
    color: bool = False,
    refs_scanned: list[str] | None = None,
) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    out: list[str] = []
    for f in findings:
        location = safe(f.path) + (f":{f.line}" if f.line is not None else "")
        label = paint(_COLORS[f.severity], f"{f.severity.name:<8}")
        out.append(f"{label}  {location}  [{f.rule_id}]")
        out.append(f"          {safe(f.message)}")
        if f.snippet:
            out.append(paint(_DIM, f"          > {safe(f.snippet)}"))
        if f.refs:
            shown = ", ".join(f.refs[:_MAX_REFS_SHOWN])
            if len(f.refs) > _MAX_REFS_SHOWN:
                shown += f" and {len(f.refs) - _MAX_REFS_SHOWN} more"
            out.append(f"          only on {safe(shown)}; checking it out brings this in")
        out.append("")

    counts = Counter(f.severity for f in findings)
    if refs_scanned:
        out.append(f"Also scanned {len(refs_scanned)} branches and tags without checking them out.")
    if not findings:
        out.append(f"{safe(target)}: nothing found that runs on its own.")
    else:
        out.append(
            f"{safe(target)}: {counts[Severity.CRITICAL]} critical, "
            f"{_warnings(counts[Severity.WARNING])}. Don't open, install, test or "
            "commit in this project until you've read each finding."
            if counts[Severity.CRITICAL]
            else f"{safe(target)}: {_warnings(counts[Severity.WARNING])}, no critical findings."
        )
    return "\n".join(out)


def _warnings(n: int) -> str:
    return f"{n} warning" if n == 1 else f"{n} warnings"
