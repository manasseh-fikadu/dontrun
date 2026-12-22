"""Command line: `dontrun <folder or .zip>`.

Exit codes: 0 clean, 1 warnings, 2 critical, 3 dontrun couldn't scan. Usage
errors also exit 3, not argparse's usual 2, so they never look like a
critical finding.
"""

import argparse
import os
import sys
from pathlib import Path
from typing import NoReturn

from dontrun import __version__
from dontrun.report import exit_code, safe, to_json, to_text
from dontrun.scanner import scan_all
from dontrun.tree import MIB, Limits, NotScannable, open_tree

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
        epilog="Exit codes: 0 clean, 1 warnings, 2 critical, 3 couldn't scan.",
    )
    parser.add_argument("target", type=Path, help="folder or .zip to scan")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument(
        "--no-branches",
        action="store_true",
        help="scan only the files as given, not every branch and tag in .git",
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


def run(argv: list[str] | None = None) -> int:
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

    if args.json:
        print(to_json(str(target), result.findings, result.refs_scanned))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(to_text(str(target), result.findings, color=color, refs_scanned=result.refs_scanned))
    return exit_code(result.findings)


def main() -> NoReturn:
    sys.exit(run())
