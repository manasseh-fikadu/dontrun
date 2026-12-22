"""The finding model shared by every check and report."""

from dataclasses import dataclass

from dontrun.rules import RULES, Severity

__all__ = ["Finding", "Severity", "make_snippet"]


@dataclass(frozen=True, slots=True)
class Finding:
    """One place where code could run on its own, or where dontrun couldn't look.

    `path` is relative to the scanned folder or zip, with `/` separators.
    `line` is 1-based, or None when the finding is about the whole file.
    `refs` is empty for findings in the files as given, and names the branches
    and tags otherwise.
    """

    severity: Severity
    rule_id: str
    path: str
    message: str
    line: int | None = None
    snippet: str | None = None
    # Branches and tags the finding is on, when it's not in the working tree.
    refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        rule = RULES.get(self.rule_id)
        if rule is None or self.severity not in rule.severities:
            raise ValueError(f"unregistered rule or severity: {self.rule_id} {self.severity}")

    def sort_key(self) -> tuple[int, bool, str, int, str]:
        return (-self.severity, bool(self.refs), self.path, self.line or 0, self.rule_id)


SNIPPET_MAX = 160


def make_snippet(text: str) -> str:
    """Trim a line of scanned text for display."""
    text = text.strip()
    if len(text) > SNIPPET_MAX:
        return text[: SNIPPET_MAX - 3] + "..."
    return text
