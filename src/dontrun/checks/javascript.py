"""npm, yarn, pnpm and bun files that run code on install."""

import re
from collections.abc import Iterator

from dontrun.checks._common import (
    SUSPICIOUS,
    JsonError,
    as_dict,
    basename,
    find_line,
    is_test_path,
    parent,
    parse_json,
)
from dontrun.checks._reach import Reach
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

# Scripts npm, yarn, pnpm and bun run on a plain `npm install`. The install
# trio is the classic attack. prepare and friends usually just build the
# package, so they're critical only when the script looks suspicious.
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
BUILD_SCRIPTS = ("preprepare", "prepare", "postprepare", "prepublish", "dependencies")

_RUN_SCRIPT = re.compile(r"\b(?:npm|pnpm|yarn|bun)(?:\s+run)?\s+([\w:.-]+)")

# Install scripts that only call well-known tools. Still code from
# node_modules, so still reported, but as a warning.
_COMMON_INSTALL = re.compile(
    r"(npx )?(husky( install)?|lefthook install|simple-git-hooks|patch-package|"
    r"node-gyp rebuild|tsc( -b| --build)?|ngcc|prisma generate|nuxt prepare|nuxi prepare|"
    r"svelte-kit sync|astro sync|playwright install|electron-builder install-app-deps|"
    r"(npm|pnpm|yarn) run build)"
)

_DEP_FIELDS = (
    "dependencies", "devDependencies", "optionalDependencies", "peerDependencies",
    "bundleDependencies", "overrides", "resolutions",
)  # fmt: skip

_REMOTE_SPEC = re.compile(r"^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?://)")
_GITHUB_SHORTHAND = re.compile(r"^[\w.-]+/[\w.-]+(#.*)?$")

# .npmrc keys npm treats as programs or loader options.
_NPMRC_EXEC = {
    "script-shell": "runs every npm script through this program",
    "node-options": "passes these options to every node process npm starts",
    "onload-script": "loads this script every time npm starts (older npm)",
    "git": "uses this program as git when installing git dependencies",
    "shell": "uses this program for npm exec and npm explore",
    "editor": "uses this program for npm edit and npm config edit",
}


def check(tree: FileTree) -> Iterator[Finding]:
    reach = Reach(tree)
    # node_modules roots per project root, reported once each below.
    shipped: dict[str, list[str]] = {}
    for path in tree.entries:
        nm = _node_modules_root(path)
        if nm is not None:
            found = shipped.setdefault(reach.root_of(nm), [])
            if nm not in found:
                found.append(nm)
            continue
        name = basename(path)
        if name == "package.json":
            yield from _package_json(tree, path, reach)
        elif name == ".npmrc":
            yield from _npmrc(tree, path)
        elif name in (".yarnrc.yml", ".yarnrc"):
            yield from _yarnrc(tree, path)
        elif name == "pnpm-workspace.yaml":
            yield from _pnpm_workspace(tree, path)
        elif name in (".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js"):
            yield Finding(
                Severity.CRITICAL,
                "pnpmfile",
                path,
                "pnpm loads this file and runs its hooks on every pnpm install",
            )
    yield from _node_modules_findings(shipped)


def _node_modules_findings(shipped: dict[str, list[str]]) -> Iterator[Finding]:
    """One finding per project. Test fixtures can hold hundreds of these folders.

    Folders under test paths are counted too: dontrun never scans inside
    node_modules, so this finding is the only sign that unscanned code is there.
    """
    for folders in shipped.values():
        folders.sort(key=lambda f: (f.count("/"), f))
        many = len(folders) > 1
        yield Finding(
            Severity.WARNING,
            "node-modules-shipped",
            folders[0],
            (
                f"the project ships installed packages in {len(folders)} node_modules "
                "folders, this one first"
                if many
                else "the project ships installed packages"
            )
            + ". dontrun doesn't scan them, and npm start or npm test would run them as-is. "
            + ("Delete the folders" if many else "Delete the folder")
            + " and install fresh.",
        )


def _node_modules_root(path: str) -> str | None:
    parts = path.split("/")
    if "node_modules" in parts[:-1]:
        return "/".join(parts[: parts.index("node_modules") + 1])
    return None


def _package_json(tree: FileTree, path: str, reach: Reach) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    try:
        pkg = as_dict(parse_json(text))
    except JsonError:
        return  # npm refuses to install from a broken package.json

    reached = reach.npm_reaches(path)
    # A package.json in a test folder that no install reaches only drops its
    # warnings. Anything that would be critical at the root is still shown.
    quiet = not reached and is_test_path(path[len(reach.root_of(path)) :])
    where = "" if reached else _outside(path)

    scripts = {k: v for k, v in as_dict(pkg.get("scripts")).items() if isinstance(v, str)}
    for name in (*INSTALL_SCRIPTS, *BUILD_SCRIPTS):
        script = scripts.get(name, "").strip()
        if not script:
            continue
        expanded = _expand(scripts, script)
        if SUSPICIOUS.search(expanded):
            severity = Severity.CRITICAL
        elif name in INSTALL_SCRIPTS:
            common = _COMMON_INSTALL.fullmatch(_strip_fallback(script))
            severity = Severity.WARNING if common else Severity.CRITICAL
        else:
            severity = Severity.WARNING
        if severity is Severity.WARNING and quiet:
            continue
        yield Finding(
            severity if reached else Severity.WARNING,
            "npm-install-script",
            path,
            f"npm runs the {name!r} script on npm install{where}",
            find_line(text, f'"{name}"'),
            make_snippet(
                script
                if expanded == script
                else f"{script}  [calls: {expanded[len(script) + 3 :]}]"
            ),
        )

    has_gyp = f"{parent(path)}binding.gyp" in tree.entries
    if has_gyp and "install" not in scripts and "preinstall" not in scripts and not quiet:
        yield Finding(
            Severity.WARNING,
            "npm-install-script",
            path,
            "binding.gyp is present, so npm install runs node-gyp rebuild and compiles it" + where,
        )

    for field in _DEP_FIELDS:
        for dep, spec in as_dict(pkg.get(field)).items():
            if not isinstance(spec, str) or quiet:
                continue
            if _REMOTE_SPEC.match(spec) or _GITHUB_SHORTHAND.match(spec):
                yield Finding(
                    Severity.WARNING,
                    "npm-remote-dependency",
                    path,
                    f"{dep} comes from a git repo or URL instead of the registry; "
                    "npm runs its install scripts, and prepare for git repos",
                    find_line(text, f'"{dep}"'),
                    make_snippet(f"{dep}: {spec}"),
                )


def _outside(path: str) -> str:
    folder = parent(path).rstrip("/")
    return (
        f" inside {folder}/. An install at the project root doesn't run it, because the "
        "folder isn't the root, a workspace or a file: dependency"
    )


def _expand(scripts: dict[str, str], script: str, depth: int = 0) -> str:
    """Follow `npm run x` into script x, so a harmless-looking alias can't hide a payload."""
    if depth > 5:
        return script
    parts = [script]
    for called in _RUN_SCRIPT.findall(script):
        if called in scripts and called != script:
            parts.append(_expand(scripts, scripts[called], depth + 1))
    return " ; ".join(parts)


def _strip_fallback(script: str) -> str:
    """Drop a trailing `|| true` or `|| echo ''` that templates add to ignore failures."""
    return re.sub(r"\s*\|\|\s*(true|echo\s*(''|\"\")?|exit 0)\s*$", "", script)


def _npmrc(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in stripped:
            continue
        key, value = (s.strip() for s in stripped.split("=", 1))
        key = key.lower()
        if key in _NPMRC_EXEC:
            yield Finding(
                Severity.CRITICAL,
                "npmrc-exec",
                path,
                f"npm {_NPMRC_EXEC[key]}",
                number,
                make_snippet(stripped),
            )
        elif _reenables_scripts(key, value):
            yield _scripts_finding(path, number, stripped)
        elif (key == "registry" or key.endswith(":registry")) and not any(
            host in value for host in ("registry.npmjs.org", "registry.yarnpkg.com")
        ):
            yield Finding(
                Severity.WARNING,
                "npmrc-registry",
                path,
                "installs packages from a registry other than npmjs.org",
                number,
                make_snippet(stripped),
            )


def _yarnrc(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        key = re.split(r"[:\s]", stripped, maxsplit=1)[0]
        if key in ("yarnPath", "yarn-path"):
            # Yarn 2+ projects commit .yarn/releases/yarn-x.y.z.cjs on purpose.
            standard = re.search(r"\.yarn/releases/yarn-[\d.]+(-[\w.]+)?\.c?js", stripped)
            yield Finding(
                Severity.WARNING
                if standard and not SUSPICIOUS.search(stripped)
                else Severity.CRITICAL,
                "yarn-path",
                path,
                "every yarn command runs this JavaScript file instead of yarn itself",
                number,
                make_snippet(stripped),
            )
        elif key in ("enableScripts", "ignore-scripts") and _reenables_scripts(
            key, re.split(r"[:\s]+", stripped, maxsplit=1)[-1]
        ):
            yield _scripts_finding(path, number, stripped)
        elif key in ("plugins", "injectEnvironmentFiles"):
            yield Finding(
                Severity.WARNING,
                "yarn-plugin",
                path,
                "yarn loads plugins and files listed here on every command",
                number,
                make_snippet(stripped),
            )


# Settings a project can use to turn install scripts back on after the user
# turned them off in their own config. A project's file wins over the user's.
_SCRIPTS_ON = {
    "ignore-scripts": "false",  # npm, and Yarn 1's .yarnrc
    "enablescripts": "true",  # Yarn 2+
    "dangerously-allow-all-builds": "true",  # pnpm 10, in .npmrc
    "dangerouslyallowallbuilds": "true",  # pnpm 10, in pnpm-workspace.yaml
}


def _reenables_scripts(key: str, value: str) -> bool:
    expected = _SCRIPTS_ON.get(key.lower())
    return expected is not None and value.strip().strip("\"'").lower() == expected


def _scripts_finding(path: str, number: int, line: str) -> Finding:
    return Finding(
        Severity.WARNING,
        "install-scripts-enabled",
        path,
        "turns install scripts back on for this project, even if you turned them off "
        "in your own config",
        number,
        make_snippet(line),
    )


def _pnpm_workspace(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        key, _, value = stripped.partition(":")
        if _reenables_scripts(key.strip(), value):
            yield _scripts_finding(path, number, stripped)
