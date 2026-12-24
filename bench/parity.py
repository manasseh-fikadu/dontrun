"""Check that a port of dontrun reports what the Python version reports.

As a pytest plugin, it runs the project's own test suite against a port. Tests
that go through the command line or `harden.run` call the port instead:

    DONTRUN_PORT=/path/to/dontrun PYTHONPATH=bench uv run pytest -p parity

Some tests swap in a small advisory list or a made-up file hash, so for this
the port needs its test hooks: `--features test-hooks` or `-tags testhooks`.

As a script, it compares `--json` reports on real repos. Finding order is
ignored where Python's own sort leaves ties:

    uv run python bench/parity.py --port /path/to/dontrun ~/.cache/dontrun-bench/*
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import dontrun.cli
from dontrun import harden
from dontrun.checks import npm_packages
from dontrun.indicators import FILE_HASHES

TOOLS = ("npm", "yarn", "direnv", "mise", "claude", "codex")
real_advisories = npm_packages.advisories
real_hashes = dict(FILE_HASHES)


def call(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    port = os.environ["DONTRUN_PORT"]
    return subprocess.run(  # noqa: S603
        [port, *argv], env=env, capture_output=True, encoding="utf-8", timeout=120, check=False
    )


def advisory_lines() -> str:
    rows = []
    for name, advisory in npm_packages.advisories().items():
        ids = ",".join(i.removeprefix("GHSA-") for i in advisory.ids)
        versions = "*" if advisory.ranges is None else "|".join(advisory.ranges)
        rows.append(f"{name}\t{ids}\t2026-01-01\t{versions}\n")
    return "".join(rows)


def with_harden_env(env: harden.Env, folder: Path) -> dict[str, str]:
    for tool in TOOLS:
        if env.which(tool):
            (folder / tool).touch(mode=0o755)
    return {
        **env.environ,
        "HOME": str(env.home),
        "PATH": str(folder),
        "DONTRUN_TEST_PLATFORM": env.platform,
    }


def port_run(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    with tempfile.TemporaryDirectory() as tmp:
        if argv[:1] == ["harden"]:
            env = with_harden_env(harden.Env.current(), Path(tmp))
        else:
            env = dict(os.environ)
            if npm_packages.advisories is not real_advisories:
                listed = Path(tmp) / "advisories.tsv"
                listed.write_text(advisory_lines(), encoding="utf-8")
                env["DONTRUN_TEST_ADVISORIES"] = str(listed)
            added = {h: about for h, about in FILE_HASHES.items() if h not in real_hashes}
            env["DONTRUN_TEST_HASHES"] = "\n".join(f"{h}\t{a}" for h, a in added.items())
        done = call(argv, env)
    sys.stdout.write(done.stdout)
    sys.stderr.write(done.stderr)
    if done.returncode == 3 and "usage:" in done.stderr.lower():
        raise SystemExit(3)  # as argparse does
    return done.returncode


def port_harden(env: harden.Env) -> list[tuple[str, list[harden.Check] | None]]:
    with tempfile.TemporaryDirectory() as tmp:
        done = call(["harden", "--json"], with_harden_env(env, Path(tmp)))
    areas: list[tuple[str, list[harden.Check] | None]] = []
    for area in json.loads(done.stdout)["areas"]:
        checks = [
            harden.Check(
                area=area["area"],
                setting=c["setting"],
                status=harden.Status(c["status"]),
                current=c["current"],
                blocks=c["blocks"],
                breaks=c["breaks"],
                fix=c["fix"],
                where=c["file"],
            )
            for c in area["checks"]
        ]
        areas.append((area["area"], checks if area["installed"] else None))
    return areas


if __name__ != "__main__":
    dontrun.cli.run = port_run
    harden.run = port_harden


def report(tool: str, target: str, flags: list[str]) -> dict[str, Any]:
    argv = [tool, target, "--json", *flags]
    done = subprocess.run(argv, capture_output=True, encoding="utf-8", check=False)  # noqa: S603
    if done.returncode not in (0, 1, 2):
        raise SystemExit(f"{' '.join(argv)} exited with {done.returncode}: {done.stderr}")
    return {"exit_code": done.returncode, **json.loads(done.stdout)}


def compare(reference: str, port: str, target: str, flags: list[str]) -> list[str]:
    old, new = report(reference, target, flags), report(port, target, flags)
    before, after = ({json.dumps(f, sort_keys=True) for f in r.pop("findings")} for r in (old, new))
    lines = [f"  only in the port: {f}" for f in sorted(after - before)]
    lines += [f"  missing from the port: {f}" for f in sorted(before - after)]
    lines += [
        f"  {key}: {old[key]!r} became {new.get(key)!r}" for key in old if old[key] != new[key]
    ]
    return [f"{target}: {len(before)} findings, {len(lines)} differences", *lines]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="+")
    parser.add_argument("--reference", default=str(Path(sys.executable).with_name("dontrun")))
    parser.add_argument("--port", required=True)
    parser.add_argument("--no-branches", action="store_true")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    flags = ["--no-branches"] if args.no_branches else []
    failed = False
    with ThreadPoolExecutor(args.jobs) as pool:
        for lines in pool.map(lambda t: compare(args.reference, args.port, t, flags), args.targets):
            print("\n".join(lines), flush=True)
            failed |= len(lines) > 1
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
