"""Time dontrun builds against each other on the repos from corpus.py.

uv run python bench/corpus.py ~/.cache/dontrun-bench
uv run python bench/bench.py ~/.cache/dontrun-bench \
    --tool python=.venv/bin/dontrun --tool rust=rust/target/release/dontrun

Each run is a fresh process with its output thrown away. Tools take turns
within a round, so a busy moment on the machine hits all of them. Linux counts
this script's own memory in a child's peak, so nothing shows less than about 15 MB.
"""

import argparse
import json
import os
import statistics
import time
from pathlib import Path

CASES: dict[str, list[str]] = {
    "startup (--version)": ["--version"],
    "demo": ["demo"],
    "flask, files": ["{c}/flask", "--no-branches"],
    "express, files": ["{c}/express", "--no-branches"],
    "flask, files + every 3.x tag": ["{c}/flask"],
    "flask, zip": ["{c}/flask.zip"],
}
# These take 7 to 20 seconds a run, so they only run with --large.
LARGE: dict[str, list[str]] = {
    "vite, packages/vite": ["{c}/vite/packages/vite", "--no-branches"],
    "vite, zip": ["{c}/vite.zip"],
}


def measure(argv: list[str]) -> tuple[float, float, float]:
    """Run once and return (wall seconds, CPU seconds, peak memory in MB)."""
    null = os.open(os.devnull, os.O_RDWR)
    actions = [(os.POSIX_SPAWN_DUP2, null, 1), (os.POSIX_SPAWN_DUP2, null, 2)]
    start = time.perf_counter()
    pid = os.posix_spawn(argv[0], argv, os.environ, file_actions=actions)
    _, status, usage = os.wait4(pid, 0)
    wall = time.perf_counter() - start
    os.close(null)
    code = os.waitstatus_to_exitcode(status)
    if code not in (0, 1, 2):
        raise SystemExit(f"{' '.join(argv)} exited with {code}")
    return wall, usage.ru_utime + usage.ru_stime, usage.ru_maxrss / 1024


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--tool", action="append", required=True, metavar="NAME=PATH")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--large", action="store_true", help="time the slow cases instead")
    parser.add_argument("--case", default="", help="only cases whose name contains this")
    parser.add_argument("--json", type=Path, help="also write every sample here")
    args = parser.parse_args()
    tools = {n: str(Path(p).absolute()) for n, p in (t.split("=", 1) for t in args.tool)}
    samples: dict[str, dict[str, list[tuple[float, float, float]]]] = {}
    for case, template in (LARGE if args.large else CASES).items():
        if args.case not in case:
            continue
        argv = [a.format(c=args.corpus.expanduser()) for a in template]
        by_tool = samples[case] = {name: [] for name in tools}
        measure([next(iter(tools.values())), *argv])  # warm the page cache and .pyc files
        for _ in range(args.runs):
            for name, path in tools.items():
                by_tool[name].append(measure([path, *argv]))
    if args.json:
        args.json.write_text(json.dumps(samples, indent=1))

    base = next(iter(tools))
    print("| Case | Tool | Wall, median | Wall, min-max | CPU | Peak memory | Speedup |")
    print("|---|---|---:|---:|---:|---:|---:|")
    for case, by_tool in samples.items():
        base_wall = statistics.median(s[0] for s in by_tool[base])
        for name, runs in by_tool.items():
            wall, cpu, memory = (statistics.median(s[i] for s in runs) for i in range(3))
            low, high = min(s[0] for s in runs), max(s[0] for s in runs)
            print(
                f"| {case} | {name} | {wall * 1000:,.0f} ms | {low * 1000:,.0f}-{high * 1000:,.0f}"
                f" | {cpu * 1000:,.0f} ms | {memory:,.0f} MB | {base_wall / wall:.1f}x |"
            )


if __name__ == "__main__":
    main()
