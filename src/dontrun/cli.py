"""Command line: `dontrun <folder or .zip>`.

Exit codes: 0 clean, 1 warnings, 2 critical, 3 dontrun couldn't scan. Usage
errors also exit 3, not argparse's usual 2, so they never look like a
critical finding.
"""

import argparse
import fnmatch
import os
import sys
from pathlib import Path
from typing import NoReturn

from dontrun import __version__
from dontrun import demo as demo_module
from dontrun import harden as harden_module
from dontrun.report import exit_code, safe, to_json, to_text
from dontrun.rules import RULES, Severity, rule_text
from dontrun.sarif import to_sarif
from dontrun.scanner import ScanResult, scan_all
from dontrun.tree import MIB, Limits, NotScannable, ZipTree, open_tree

EXIT_ERROR = 3


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    defaults = Limits()
    parser = _Parser(
        prog="dontrun",
        description=(
            "Report every place in a folder or zip where code could run on its own "
            "when you open, install, test or commit it. Reads files only; runs nothing."
        ),
        epilog=(
            "Exit codes: 0 clean, 1 warnings, 2 critical, 3 couldn't scan. "
            "Run 'dontrun explain' to list the rules, or 'dontrun explain RULE' for one. "
            "Run 'dontrun demo' to scan a harmless copy of a booby-trapped repo, "
            "or 'dontrun harden' to check your own git, editor and npm settings."
        ),
    )
    parser.add_argument("target", type=Path, help="folder or .zip to scan")
    _add_format(parser)
    parser.add_argument(
        "--no-branches",
        action="store_true",
        help="scan only the files as given, not every branch and tag in .git",
    )
    parser.add_argument(
        "--min-severity",
        choices=["warning", "critical"],
        default="warning",
        help="hide findings below this severity; the exit code follows what's shown",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="hide findings in paths matching GLOB, such as 'tests/*' (repeatable)",
    )
    parser.add_argument("--version", action="version", version=f"dontrun {__version__}")
    zips = parser.add_argument_group("limits")
    zips.add_argument(
        "--max-file-size",
        type=int,
        metavar="MB",
        default=defaults.max_file_size // MIB,
        help="skip files bigger than this (default: %(default)s)",
    )
    zips.add_argument(
        "--max-total-size",
        type=int,
        metavar="MB",
        default=defaults.max_total_size // MIB,
        help="stop reading a zip past this unpacked size (default: %(default)s)",
    )
    zips.add_argument(
        "--max-entries",
        type=int,
        metavar="N",
        default=defaults.max_entries,
        help="read at most this many zip entries (default: %(default)s)",
    )
    zips.add_argument(
        "--max-ratio",
        type=float,
        metavar="R",
        default=defaults.max_ratio,
        help="skip zip entries that unpack more than R times their size (default: %(default)s)",
    )
    return parser


def explain(argv: list[str]) -> int:
    if not argv:
        width = max(len(r) for r in RULES)
        for rule in RULES.values():
            print(f"{rule.id:<{width}}  {rule.title}")
        return 0
    rule = RULES.get(argv[0])
    if rule is None:
        print(
            f"dontrun: no rule named {safe(argv[0])!r}; run 'dontrun explain' for the list",
            file=sys.stderr,
        )
        return EXIT_ERROR
    print(rule_text(rule))
    return 0


def demo(argv: list[str]) -> int:
    """Scan a harmless copy of the Upwork sample, built in memory."""
    parser = _Parser(prog="dontrun demo", description=demo_module.__doc__)
    _add_format(parser)
    args = parser.parse_args(argv)
    limits = Limits()
    with ZipTree(demo_module.build_zip(), limits, label=demo_module.LABEL) as tree:
        result = scan_all(tree, limits)
    return _report(demo_module.LABEL, result, args.format)


def harden(argv: list[str]) -> int:
    """Check your own git, editor and npm settings. Reads them; changes nothing."""
    parser = _Parser(prog="dontrun harden", description=harden.__doc__)
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    args = parser.parse_args(argv)
    areas = harden_module.run(harden_module.Env.current())
    if args.json:
        print(harden_module.to_json(areas))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(harden_module.to_text(areas, color=color))
    return harden_module.exit_code(areas)


def _add_format(parser: argparse.ArgumentParser) -> None:
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument(
        "--json",
        action="store_const",
        const="json",
        dest="format",
        help="print JSON instead of text",
    )
    formats.add_argument(
        "--sarif",
        action="store_const",
        const="sarif",
        dest="format",
        help="print SARIF 2.1.0, for GitHub code scanning",
    )
    parser.set_defaults(format="text")


def _report(label: str, result: ScanResult, output: str) -> int:
    if output == "json":
        print(to_json(label, result.findings, result.refs_scanned))
    elif output == "sarif":
        print(to_sarif(result.findings, result.refs_scanned))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(to_text(label, result.findings, color=color, refs_scanned=result.refs_scanned))
    return exit_code(result.findings)


def run(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # `explain`, `demo` and `harden` are words, not flags, so a folder with one of those
    # names needs a path such as ./explain.
    if argv[:1] == ["explain"]:
        return explain(argv[1:])
    if argv[:1] == ["demo"]:
        return demo(argv[1:])
    if argv[:1] == ["harden"]:
        return harden(argv[1:])
    args = _build_parser().parse_args(argv)
    limits = Limits(
        max_file_size=args.max_file_size * MIB,
        max_total_size=args.max_total_size * MIB,
        max_entries=args.max_entries,
        max_ratio=args.max_ratio,
    )
    target: Path = args.target
    try:
        tree = open_tree(target, limits)
    except NotScannable as err:
        print(f"dontrun: {safe(str(err))}", file=sys.stderr)
        return EXIT_ERROR
    with tree:
        result = scan_all(tree, limits, branches=not args.no_branches)
    floor = Severity.CRITICAL if args.min_severity == "critical" else Severity.WARNING
    patterns: list[str] = args.exclude
    result.findings = [
        f
        for f in result.findings
        if f.severity >= floor and not any(fnmatch.fnmatchcase(f.path, p) for p in patterns)
    ]
    return _report(str(target), result, args.format)


def main() -> NoReturn:
    sys.exit(run())
