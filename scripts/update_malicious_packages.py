"""Rebuild src/dontrun/data/malicious_npm.tsv from the GitHub Advisory Database.

Run it from the repo root:

    GITHUB_TOKEN=... uv run python scripts/update_malicious_packages.py

It sends GET requests to https://api.github.com/advisories with
type=malware and ecosystem=npm, one week of publish dates at a time on
several threads, follows each week's `next` links, and writes one line per
package name. The full run takes about 25 minutes. A token is optional,
but without one GitHub allows only 60 requests an hour, which isn't enough
for the whole list.

The scanner never runs this script and never touches the network. It reads
only the file this script writes.
"""

import http.client
import json
import os
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, cast

API = "https://api.github.com/advisories?type=malware&ecosystem=npm&per_page=100"
OUT = Path(__file__).resolve().parent.parent / "src" / "dontrun" / "data" / "malicious_npm.tsv"
TIMEOUT = 30
RETRIES = 4
MAX_PAGES = 500
WORKERS = 12
# GitHub's oldest npm malware advisories were published in 2022.
FIRST_DAY = date(2019, 1, 7)

ATTRIBUTION = (
    "Data from the GitHub Advisory Database (https://github.com/advisories), "
    "licensed under CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/). "
    "dontrun keeps only the package name, the affected versions, the advisory id "
    "and the publish date of each npm malware advisory, and merges advisories "
    "by package name."
)

_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


def fetch_page(url: str, token: str | None) -> tuple[list[dict[str, Any]], str | None]:
    if not url.startswith("https://api.github.com/"):
        raise ValueError(f"refusing to fetch {url}")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "dontrun-update-malicious-packages",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    for attempt in range(1, RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310
                body = cast(list[dict[str, Any]], json.loads(response.read()))
                match = _NEXT.search(response.headers.get("Link", ""))
            return body, match.group(1) if match else None
        except (OSError, http.client.HTTPException, ValueError) as err:
            if attempt == RETRIES:
                raise
            print(f"retrying after {err!r}", file=sys.stderr)
            time.sleep(2 * attempt)
    raise AssertionError("unreachable")


def ranges_of(advisory: dict[str, Any]) -> dict[str, list[str]]:
    """Package name to the version ranges this advisory marks as malicious."""
    out: dict[str, list[str]] = {}
    for vuln in cast(list[dict[str, Any]], advisory.get("vulnerabilities") or []):
        package = cast(dict[str, Any], vuln.get("package") or {})
        if package.get("ecosystem") != "npm" or not package.get("name"):
            continue
        spec = str(vuln.get("vulnerable_version_range") or "").strip()
        out.setdefault(str(package["name"]), []).append(spec)
    return out


# Ranges GitHub uses for "every version".
ALL_VERSIONS = frozenset({"", "*", "> 0", ">= 0", "> 0.0.0", ">= 0.0.0"})


@dataclass
class Entry:
    ids: set[str] = field(default_factory=set[str])
    published: str = ""
    ranges: set[str] | None = field(default_factory=set[str])  # None means every version


def build(advisories: list[dict[str, Any]]) -> dict[str, Entry]:
    """Merge advisories by package name."""
    packages: dict[str, Entry] = {}
    for advisory in advisories:
        if advisory.get("withdrawn_at") or advisory.get("type") != "malware":
            continue
        published = str(advisory.get("published_at") or "")[:10]
        for name, specs in ranges_of(advisory).items():
            entry = packages.setdefault(name, Entry())
            entry.ids.add(str(advisory["ghsa_id"]).removeprefix("GHSA-"))
            entry.published = max(entry.published, published)
            if entry.ranges is not None:
                entry.ranges = None if ALL_VERSIONS & set(specs) else entry.ranges | set(specs)
    return dict(sorted(packages.items()))


def week_windows(first: date, last: date) -> list[str]:
    """`published` filters, one per week, so the pages can be fetched in parallel."""
    windows: list[str] = []
    start = first
    while start <= last:
        windows.append(f"{start.isoformat()}..{(start + timedelta(days=6)).isoformat()}")
        start += timedelta(days=7)
    return windows


def fetch_window(window: str, token: str | None) -> list[dict[str, Any]]:
    advisories: list[dict[str, Any]] = []
    url: str | None = f"{API}&published={window}"
    pages = 0
    while url:
        if pages == MAX_PAGES:
            raise RuntimeError(f"{window} has more than {MAX_PAGES} pages")
        page, url = fetch_page(url, token)
        advisories.extend(page)
        pages += 1
    return advisories


def write(packages: dict[str, Entry], advisories: int) -> None:
    """Write one package per line, which keeps the file small and its diffs readable."""
    fetched = datetime.now(UTC).date().isoformat()
    header = [
        "# npm packages that the GitHub Advisory Database lists as malware.",
        "# Source: https://github.com/advisories?query=type%3Amalware+ecosystem%3Anpm",
        f"# {ATTRIBUTION}",
        f"# Fetched on {fetched}: {advisories} advisories, {len(packages)} packages.",
        "# Rebuilt by scripts/update_malicious_packages.py. Columns, separated by tabs:",
        "# package name; advisory ids without the GHSA- prefix, separated by commas;",
        "# the latest advisory's publish date; and the malicious versions, either *",
        "# for every version or GitHub's version ranges separated by |.",
    ]
    rows = [
        "\t".join(
            (
                name,
                ",".join(sorted(entry.ids)),
                entry.published,
                "*" if entry.ranges is None else "|".join(sorted(entry.ranges)),
            )
        )
        for name, entry in packages.items()
    ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(header + rows) + "\n", encoding="utf-8")


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    windows = week_windows(FIRST_DAY, datetime.now(UTC).date())
    by_id: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for done, advisories in enumerate(pool.map(partial(fetch_window, token=token), windows)):
            for advisory in advisories:
                by_id[str(advisory["ghsa_id"])] = advisory
            if done % 50 == 49:
                print(f"{done + 1}/{len(windows)} weeks, {len(by_id)} advisories", file=sys.stderr)
    packages = build(list(by_id.values()))
    write(packages, len(by_id))
    print(
        f"{len(by_id)} advisories, {len(packages)} packages, {OUT.stat().st_size} bytes in {OUT}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
