"""The finding model shared by every check and report."""

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """How bad a finding is. The highest severity found is the exit code."""

    WARNING = 1
    CRITICAL = 2

    @property
    def label(self) -> str:
        return self.name.lower()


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

    def sort_key(self) -> tuple[int, bool, str, int, str]:
        return (-self.severity, bool(self.refs), self.path, self.line or 0, self.rule_id)


SNIPPET_MAX = 160


def make_snippet(text: str) -> str:
    """Trim a line of scanned text for display."""
    text = text.strip()
    if len(text) > SNIPPET_MAX:
        return text[: SNIPPET_MAX - 3] + "..."
    return text
