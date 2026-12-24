"""known-malicious-package: npm dependencies on GitHub's malware advisory list.

Most cases swap in a small advisory list, so they test the parsers and the
version matching without depending on what the bundled list holds today. The
last tests read the bundled list itself.
"""

import json
from pathlib import Path

import pytest
from conftest import Scan, rules, write_files

from dontrun.checks import npm_packages
from dontrun.checks.npm_packages import Advisory, advisories, in_range, version_key

C = "critical"
RULE = "known-malicious-package"

FAKE = {
    # Every version is malware, like a typosquat.
    "evil-pkg": Advisory(None, ("GHSA-aaaa-aaaa-aaaa",)),
    "@evil/plugin": Advisory(None, ("GHSA-bbbb-bbbb-bbbb",)),
    # A real package that had a few versions hijacked.
    "hijacked-lib": Advisory(("= 1.2.3", ">= 2.0.0, < 2.0.2"), ("GHSA-cccc-cccc-cccc",)),
}


@pytest.fixture(autouse=True)
def fake_list(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    if "bundled" not in request.node.name:
        monkeypatch.setattr(npm_packages, "advisories", lambda: FAKE)


def pkg(field: str, deps: dict[str, str]) -> str:
    return json.dumps({"name": "app", field: deps}, indent=2)


YARN_V1 = """\
# yarn lockfile v1


evil-pkg@^1.0.0, evil-pkg@^1.0.1:
  version "1.0.3"
  resolved "https://registry.yarnpkg.com/evil-pkg/-/evil-pkg-1.0.3.tgz"

zod@^3.23.0:
  version "3.23.8"
"""

YARN_BERRY = """\
__metadata:
  version: 8

"@evil/plugin@npm:^0.1.0":
  version: 0.1.4
  resolution: "@evil/plugin@npm:0.1.4"
"""

PNPM_V9 = """\
lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      hijacked-lib:
        specifier: ^2.0.0
        version: 2.0.1

packages:
  hijacked-lib@2.0.1:
    resolution: {integrity: sha512-x}
  zod@3.23.8:
    resolution: {integrity: sha512-y}

snapshots:
  hijacked-lib@2.0.1(react@18.3.1): {}
"""

PNPM_V5 = """\
lockfileVersion: 5.4

packages:
  /@evil/plugin/0.1.4:
    resolution: {integrity: sha512-x}
"""

NPM_LOCK_V3 = json.dumps(
    {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "dependencies": {"hijacked-lib": "^1.2.0"}},
            "node_modules/hijacked-lib": {"version": "1.2.3"},
            "node_modules/zod": {"version": "3.23.8"},
        },
    },
    indent=2,
)

NPM_LOCK_V1 = json.dumps(
    {
        "lockfileVersion": 1,
        "dependencies": {
            "zod": {"version": "3.23.8", "dependencies": {"evil-pkg": {"version": "2.0.0"}}}
        },
    },
    indent=2,
)

HOSTILE: dict[str, tuple[dict[str, str], set[tuple[str, str, str]]]] = {
    "dependency in package.json": (
        {"backend/package.json": pkg("dependencies", {"evil-pkg": "^1.0.0"})},
        {(C, RULE, "backend/package.json")},
    ),
    "scoped devDependency": (
        {"package.json": pkg("devDependencies", {"@evil/plugin": "0.1.4"})},
        {(C, RULE, "package.json")},
    ),
    "optional and peer dependencies": (
        {
            "package.json": json.dumps({"workspaces": ["a", "b"]}),
            "a/package.json": pkg("optionalDependencies", {"evil-pkg": "*"}),
            "b/package.json": pkg("peerDependencies", {"evil-pkg": ">=1"}),
        },
        {(C, RULE, "a/package.json"), (C, RULE, "b/package.json")},
    ),
    "npm alias to a malicious package": (
        {"package.json": pkg("dependencies", {"nice-name": "npm:evil-pkg@^1.0.0"})},
        {(C, RULE, "package.json")},
    ),
    "malicious version pinned in package.json": (
        {"package.json": pkg("dependencies", {"hijacked-lib": "1.2.3"})},
        {(C, RULE, "package.json")},
    ),
    "package-lock.json v3 with a malicious version": (
        {"package-lock.json": NPM_LOCK_V3},
        {(C, RULE, "package-lock.json")},
    ),
    "npm-shrinkwrap.json v1 nested dependency": (
        {"npm-shrinkwrap.json": NPM_LOCK_V1},
        {(C, RULE, "npm-shrinkwrap.json")},
    ),
    "yarn.lock v1": ({"yarn.lock": YARN_V1}, {(C, RULE, "yarn.lock")}),
    "yarn.lock berry": ({"yarn.lock": YARN_BERRY}, {(C, RULE, "yarn.lock")}),
    "pnpm-lock.yaml v9": ({"pnpm-lock.yaml": PNPM_V9}, {(C, RULE, "pnpm-lock.yaml")}),
    "pnpm-lock.yaml v5": ({"pnpm-lock.yaml": PNPM_V5}, {(C, RULE, "pnpm-lock.yaml")}),
}


@pytest.mark.parametrize("case", HOSTILE)
def test_hostile(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files, expected = HOSTILE[case]
    code, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == expected
    assert code == 2
    assert all("GHSA-" in f["message"] for f in report["findings"])


HARMLESS: dict[str, dict[str, str]] = {
    "a name that contains a malicious name": {
        "package.json": pkg("dependencies", {"evil-pkg-utils": "^1.0.0", "not-evil-pkg": "1"}),
        "yarn.lock": YARN_V1.replace("evil-pkg", "evil-pkgs"),
    },
    "same name in another scope": {
        "package.json": pkg("dependencies", {"@good/plugin": "0.1.4", "plugin": "0.1.4"}),
    },
    "a safe version of a hijacked package in each lockfile": {
        "package-lock.json": NPM_LOCK_V3.replace("1.2.3", "1.2.4"),
        "pnpm-lock.yaml": PNPM_V9.replace("2.0.1", "2.0.2"),
        "yarn.lock": 'hijacked-lib@^2.0.0:\n  version "2.0.2"\n',
    },
    "a range on a hijacked package in package.json": {
        # The lockfile decides which version npm installs.
        "package.json": pkg("dependencies", {"hijacked-lib": "^1.2.0"}),
    },
    "a prerelease below the hijacked range": {
        "package.json": pkg("dependencies", {"hijacked-lib": "2.0.0-beta.1"}),
    },
    "the package's name only in a script or a description": {
        "package.json": json.dumps(
            {"description": "replaces evil-pkg", "scripts": {"test": "echo evil-pkg"}}
        ),
    },
}


@pytest.mark.parametrize("case", HARMLESS)
def test_harmless(case: str, tmp_path: Path, scan_json: Scan) -> None:
    code, report = scan_json(write_files(tmp_path, HARMLESS[case]))

    assert code == 0, report["findings"]


# @evil/plugin stands in for a dependency-confusion copy of a company's
# private package: the real one lives on the company's own registry.
SCOPED = pkg("dependencies", {"@evil/plugin": "0.1.4"})

PRIVATE_SOURCE: dict[str, dict[str, str]] = {
    ".npmrc maps the scope to a private registry": {
        ".npmrc": "@evil:registry=https://npm.evil-corp.example/\n",
        "package.json": SCOPED,
    },
    ".npmrc in a parent folder": {
        ".npmrc": "@evil:registry = https://npm.evil-corp.example/\n",
        "web/package.json": SCOPED,
    },
    ".yarnrc.yml npmScopes": {
        ".yarnrc.yml": (
            "nodeLinker: node-modules\n"
            "npmScopes:\n"
            "  evil:\n"
            '    npmRegistryServer: "https://npm.evil-corp.example"\n'
            "    npmAlwaysAuth: true\n"
        ),
        "package.json": SCOPED,
        "yarn.lock": YARN_BERRY,
    },
    ".yarnrc scope registry": {
        ".yarnrc": '"@evil:registry" "https://npm.evil-corp.example/"\n',
        "package.json": SCOPED,
    },
    "package-lock.json resolved from a private host": {
        "package.json": SCOPED,
        "package-lock.json": json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/@evil/plugin": {
                        "version": "0.1.4",
                        "resolved": "https://npm.evil-corp.example/@evil/plugin/-/plugin-0.1.4.tgz",
                    }
                },
            },
            indent=2,
        ),
    },
    "yarn.lock resolved from a private host": {
        "yarn.lock": (
            '"@evil/plugin@^0.1.0":\n'
            '  version "0.1.4"\n'
            '  resolved "https://npm.evil-corp.example/@evil/plugin/-/plugin-0.1.4.tgz"\n'
        ),
    },
    "pnpm-lock.yaml tarball from a private host": {
        "pnpm-lock.yaml": (
            "lockfileVersion: '9.0'\n\n"
            "packages:\n"
            "  '@evil/plugin@0.1.4':\n"
            "    resolution: {integrity: sha512-x, "
            "tarball: https://npm.evil-corp.example/@evil/plugin/-/plugin-0.1.4.tgz}\n"
        ),
    },
}


@pytest.mark.parametrize("case", PRIVATE_SOURCE)
def test_scoped_package_from_a_private_registry_is_skipped(
    case: str, tmp_path: Path, scan_json: Scan
) -> None:
    _, report = scan_json(write_files(tmp_path, PRIVATE_SOURCE[case]))

    assert RULE not in {rule for _, rule, _ in rules(report)}


PUBLIC_SOURCE: dict[str, tuple[dict[str, str], str]] = {
    "no registry config": ({"package.json": SCOPED}, "package.json"),
    "scope mapped to registry.npmjs.org": (
        {".npmrc": "@evil:registry=https://registry.npmjs.org/\n", "package.json": SCOPED},
        "package.json",
    ),
    "unscoped package with a private default registry": (
        {
            ".npmrc": "registry=https://npm.evil-corp.example/\n",
            "package.json": pkg("dependencies", {"evil-pkg": "1.0.0"}),
        },
        "package.json",
    ),
    "private scope config in a sibling folder": (
        {
            "web/.npmrc": "@evil:registry=https://npm.evil-corp.example/\n",
            "api/package.json": SCOPED,
        },
        "api/package.json",
    ),
    "yarn.lock resolved from the public registry": (
        {
            "yarn.lock": (
                '"@evil/plugin@^0.1.0":\n'
                '  version "0.1.4"\n'
                '  resolved "https://registry.yarnpkg.com/@evil/plugin/-/plugin-0.1.4.tgz"\n'
            )
        },
        "yarn.lock",
    ),
}


@pytest.mark.parametrize("case", PUBLIC_SOURCE)
def test_package_from_the_public_registry_is_flagged(
    case: str, tmp_path: Path, scan_json: Scan
) -> None:
    files, path = PUBLIC_SOURCE[case]
    _, report = scan_json(write_files(tmp_path, files))

    assert (C, RULE, path) in rules(report)


def test_finding_points_at_the_dependency_line(tmp_path: Path, scan_json: Scan) -> None:
    text = pkg("dependencies", {"zod": "^3.23.0", "evil-pkg": "^1.0.0"})
    _, report = scan_json(write_files(tmp_path, {"package.json": text}))

    [finding] = report["findings"]
    assert finding["line"] == 5
    assert finding["snippet"] == '"evil-pkg": "^1.0.0"'


def test_lockfile_finding_names_the_version(tmp_path: Path, scan_json: Scan) -> None:
    _, report = scan_json(write_files(tmp_path, {"pnpm-lock.yaml": PNPM_V9}))

    [finding] = report["findings"]
    assert finding["line"] == 11
    assert "hijacked-lib@2.0.1" in finding["message"]


def test_installed_packages_are_left_to_node_modules_shipped(
    tmp_path: Path, scan_json: Scan
) -> None:
    files = {"node_modules/x/package.json": pkg("dependencies", {"evil-pkg": "1.0.0"})}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {("warning", "node-modules-shipped", "node_modules")}


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ("1.2.3", "= 1.2.3", True),
        ("1.2.4", "= 1.2.3", False),
        ("2.0.1", ">= 2.0.0, < 2.0.2", True),
        ("2.0.2", ">= 2.0.0, < 2.0.2", False),
        ("1.10.0", "> 1.9.0", True),
        ("1.0.0-rc.1", "< 1.0.0", True),
        ("1.0.0-rc.10", "> 1.0.0-rc.9", True),
        ("1.0.0", "<= 1.0.0", True),
        ("1.0.0", "not a range", False),
    ],
)
def test_in_range(version: str, spec: str, expected: bool) -> None:
    key = version_key(version)
    assert key is not None
    assert in_range(key, spec) is expected


def test_bundled_list_loads() -> None:
    known = advisories()

    assert len(known) > 1000
    assert all(a.ids and all(i.startswith("GHSA-") for i in a.ids) for a in known.values())
    # A range dontrun can't read would match nothing, so every range must parse.
    for advisory in known.values():
        for spec in advisory.ranges or ():
            assert all(version_key(p.strip().lstrip("<>=").strip()) for p in spec.split(","))


def test_bundled_list_flags_a_known_package(tmp_path: Path, scan_json: Scan) -> None:
    files = {"backend/package.json": pkg("dependencies", {"jsonwebauth": "^1.0.0"})}
    code, report = scan_json(write_files(tmp_path, files))

    assert code == 2
    assert rules(report) == {(C, RULE, "backend/package.json")}


def test_bundled_list_checks_versions_of_a_hijacked_package(
    tmp_path: Path, scan_json: Scan
) -> None:
    # chalk 5.6.1 was malware for a few hours in September 2025; 5.6.2 is safe.
    def lock(version: str) -> str:
        return json.dumps({"packages": {"node_modules/chalk": {"version": version}}})

    bad = write_files(tmp_path / "bad", {"package-lock.json": lock("5.6.1")})
    good = write_files(tmp_path / "good", {"package-lock.json": lock("5.6.2")})
    ranged = write_files(
        tmp_path / "ranged", {"package.json": pkg("dependencies", {"chalk": "^5"})}
    )

    assert scan_json(bad)[0] == 2
    assert scan_json(good)[0] == 0
    assert scan_json(ranged)[0] == 0


# Local dependencies never come from the registry, whatever their name.
LOCAL_NPM_LOCK_V3 = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/evil-pkg": {"resolved": "deps/evil-pkg", "link": True},
            "node_modules/@evil/plugin": {"version": "0.1.4", "resolved": "../plugin"},
            "deps/evil-pkg": {"name": "evil-pkg", "version": "1.0.0"},
        },
    },
    indent=2,
)

LOCAL_NPM_LOCK_V1 = json.dumps(
    {"lockfileVersion": 1, "dependencies": {"evil-pkg": {"version": "file:deps/evil-pkg"}}},
    indent=2,
)

LOCAL_YARN_V1 = """\
"evil-pkg@file:./deps/evil-pkg":
  version "1.0.0"
"""

LOCAL_YARN_BERRY = """\
__metadata:
  version: 8

"evil-pkg@workspace:packages/evil-pkg":
  version: 0.0.0-use.local
  resolution: "evil-pkg@workspace:packages/evil-pkg"

"@evil/plugin@portal:../plugin::locator=app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "@evil/plugin@portal:../plugin::locator=app%40workspace%3A."
"""

LOCAL_PNPM_V9 = """\
lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      evil-pkg:
        specifier: file:deps/evil-pkg
        version: file:deps/evil-pkg
      '@evil/plugin':
        specifier: link:../plugin
        version: link:../plugin

packages:
  evil-pkg@file:deps/evil-pkg:
    resolution: {directory: deps/evil-pkg, type: directory}
"""

LOCAL: dict[str, dict[str, str]] = {
    "local specs in package.json": {
        "package.json": pkg(
            "dependencies",
            {
                "evil-pkg": "file:./deps/evil-pkg",
                "@evil/plugin": "link:../plugin",
                "hijacked-lib": "workspace:*",
            },
        ),
        "deps/package.json": pkg("dependencies", {"evil-pkg": "portal:../evil-pkg"}),
    },
    "package-lock.json v3 link and relative resolved": {"package-lock.json": LOCAL_NPM_LOCK_V3},
    "package-lock.json v1 file version": {"package-lock.json": LOCAL_NPM_LOCK_V1},
    "yarn.lock v1 file descriptor": {"yarn.lock": LOCAL_YARN_V1},
    "yarn.lock berry workspace and portal": {"yarn.lock": LOCAL_YARN_BERRY},
    "pnpm-lock.yaml file and link": {"pnpm-lock.yaml": LOCAL_PNPM_V9},
    "Unity package manifest": {
        "package/package.json": json.dumps(
            {"name": "com.example.tool", "unity": "2022.3", "dependencies": {"evil-pkg": "1.0.0"}}
        ),
    },
}


@pytest.mark.parametrize("case", LOCAL)
def test_local_dependencies_are_skipped(case: str, tmp_path: Path, scan_json: Scan) -> None:
    code, report = scan_json(write_files(tmp_path, {"README.md": "# demo\n", **LOCAL[case]}))

    assert code == 0, report["findings"]


REGISTRY_NEXT_TO_LOCAL: dict[str, tuple[dict[str, str], str]] = {
    "package.json": (
        {
            "package.json": json.dumps(
                {
                    "workspaces": ["web"],
                    "dependencies": {"evil-pkg": "file:./deps/evil-pkg"},
                },
                indent=2,
            ),
            "web/package.json": pkg("dependencies", {"evil-pkg": "^1.0.0"}),
        },
        "web/package.json",
    ),
    "package-lock.json v3": (
        {
            "package-lock.json": LOCAL_NPM_LOCK_V3.replace(
                '"deps/evil-pkg": {',
                '"node_modules/zod/node_modules/evil-pkg": {"version": "1.0.3"},\n'
                '    "deps/evil-pkg": {',
            )
        },
        "package-lock.json",
    ),
    "yarn.lock v1": (
        {"yarn.lock": LOCAL_YARN_V1 + "\n" + YARN_V1.split("\n\n\n", 1)[1]},
        "yarn.lock",
    ),
}


@pytest.mark.parametrize("case", REGISTRY_NEXT_TO_LOCAL)
def test_registry_dependency_next_to_a_local_one_is_flagged(
    case: str, tmp_path: Path, scan_json: Scan
) -> None:
    files, flagged = REGISTRY_NEXT_TO_LOCAL[case]
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(C, RULE, flagged)}


@pytest.mark.parametrize(
    ("folder", "severity"),
    [
        ("examples/wasm_fetch", "warning"),
        ("packaging/npm", "warning"),
        ("backend", C),
        ("apps/client", C),
    ],
)
def test_unreached_lockfile_is_a_warning(
    folder: str, severity: str, tmp_path: Path, scan_json: Scan
) -> None:
    files = {"README.md": "# demo\n", f"{folder}/package-lock.json": NPM_LOCK_V3}
    _, report = scan_json(write_files(tmp_path, files))

    (finding,) = report["findings"]
    assert (finding["severity"], finding["rule_id"]) == (severity, RULE)
    if severity == "warning":
        assert f"inside {folder}/" in finding["message"]
