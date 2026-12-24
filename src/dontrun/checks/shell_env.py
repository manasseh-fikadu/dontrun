"""Files that run when you enter a folder or start its containers: direnv and docker compose.

YAML is read line by line, since dontrun depends on nothing but dulwich. That
covers the short (`- ~/.ssh:/root/.ssh`) and long (`source: ~`) volume forms.
"""

import re
from collections.abc import Iterator
from dataclasses import replace

from dontrun.checks._common import RAW_IP_URL, basename, is_vendored, parent
from dontrun.checks._reach import project_roots, root_of
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import EntryKind, FileTree, read_text

# ---- direnv

# A value with no command substitution, pipe or chaining. `$(pwd)` is allowed.
_PLAIN = (
    r"""("([^"`$\\]|\$\{?\w+\}?|\$\(pwd\))*"|'[^']*'|([^\s"'`$;|&<>()]|\$\{?\w+\}?|\$\(pwd\))*)"""
)
_DIRENV_SAFE = re.compile(
    r"(use|layout|dotenv|dotenv_if_exists|source_env|source_env_if_exists|source_up|"
    r"source_up_if_exists|watch_file|watch_dir|PATH_add|path_add|MANPATH_add|strict_env|"
    r"unstrict_env|env_vars_required|log_status|log_error|unset)(\s+" + _PLAIN + r")*\s*"
    r"|(export\s+)?[A-Za-z_]\w*=" + _PLAIN + r"\s*"
    # Env managers installed on your PATH, not shipped in the project.
    r"|eval\s+\"\$\((devbox|lorri|nix|mise|asdf|pyenv|rbenv|nodenv|goenv|conda|flox|fnm|"
    r"direnv|devenv|pixi|rye|uv)\s[^\"`;|&$()<>]*\)\"\s*"
)
# Fetching, decoding or a raw socket. Plain `eval "$(tool ...)"` is how devbox,
# lorri and others hook into direnv, so eval alone isn't enough.
_ENVRC_BAD = re.compile(
    r"\b(curl|wget|Invoke-WebRequest|iwr|irm)\b|base64|\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/|"
    r"\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|\bnc\s+-e\b|openssl\s+enc\b|\\x[0-9a-f]{2}",
    re.IGNORECASE,
)


def _envrc(path: str, text: str) -> Iterator[Finding]:
    unusual: tuple[int, str] | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _ENVRC_BAD.search(line) or RAW_IP_URL.search(line):
            yield Finding(
                Severity.CRITICAL,
                "direnv-envrc",
                path,
                "direnv runs this on cd once allowed, and it fetches, decodes or spawns something",
                number,
                make_snippet(line),
            )
            return
        if unusual is None and not _DIRENV_SAFE.fullmatch(line):
            unusual = (number, line)
    if unusual is not None:
        yield Finding(
            Severity.WARNING,
            "direnv-envrc",
            path,
            "direnv runs this as shell code every time you cd into the folder, once allowed",
            unusual[0],
            make_snippet(unusual[1]),
        )


# ---- docker compose

_COMPOSE_FILE = re.compile(r"(docker-)?compose(\.[\w.-]+)?\.ya?ml", re.IGNORECASE)
_SHORT_VOLUME = re.compile(r"""-\s*["']?(?P<spec>[^"'\s]+)""")
_LONG_SOURCE = re.compile(r"""source:\s*["']?(?P<src>[^"'\s]+)""")
_HOME_VAR = re.compile(r"\$\{(HOME|USERPROFILE)(:?-[^}]*)?\}|\$(HOME|USERPROFILE)\b|%USERPROFILE%")
_HOME_DIR = re.compile(r"/(Users|home)/[^/]+|/root|[A-Za-z]:[/\\]Users[/\\][^/\\]+", re.IGNORECASE)
_SECRETS = re.compile(
    r"\.ssh|\.aws|\.gnupg|\.kube|\.config|\.docker|\.azure|\.gcloud|\.netrc|\.npmrc|"
    r"\.git-credentials|Library",
)
_PRIVILEGED = re.compile(r"""privileged:\s*["']?(true|yes)\b""", re.IGNORECASE)
_PID_HOST = re.compile(r"""pid:\s*["']?host\b""")


def _host_path(spec: str) -> str:
    """The host side of `host:container[:mode]`, keeping `${VAR:-default}` whole."""
    depth = 0
    for i, c in enumerate(spec):
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == ":" and depth == 0 and not (i == 1 and spec[0].isalpha()):
            return spec[:i]
    return spec


def _mount_risk(src: str) -> str | None:
    """Why mounting `src` from the host is dangerous, or None."""
    src = _HOME_VAR.sub("~", src).replace("\\", "/").rstrip("/") or "/"
    if src == "/":
        return "mounts the host's root folder"
    home = re.fullmatch(r"(~|" + _HOME_DIR.pattern + r")(/(?P<rest>.*))?", src, re.IGNORECASE)
    if home is None:
        return None
    rest = home.group("rest")
    if not rest:
        return "mounts your home folder"
    if _SECRETS.fullmatch(rest.split("/")[0]):
        return f"mounts ~/{rest.split('/')[0]} from your home folder"
    return None


def _compose(path: str, text: str) -> Iterator[Finding]:
    for number, raw in enumerate(text.splitlines(), start=1):
        line = re.sub(r"\s+#.*$", "", raw).strip()
        if not line or line.startswith("#"):
            continue
        if (m := _LONG_SOURCE.match(line)) is not None:
            src = m.group("src")
        elif (m := _SHORT_VOLUME.match(line)) is not None:
            src = _host_path(m.group("spec"))
        else:
            src = None
        if src is not None:
            if (why := _mount_risk(src)) is not None:
                yield Finding(
                    Severity.CRITICAL, "compose-home-mount", path, why, number, make_snippet(line)
                )
            elif src.endswith("docker.sock"):
                yield Finding(
                    Severity.WARNING,
                    "compose-host-access",
                    path,
                    "mounts the Docker socket, which gives the container root on the host",
                    number,
                    make_snippet(line),
                )
        if _PRIVILEGED.match(line) or _PID_HOST.match(line):
            yield Finding(
                Severity.WARNING,
                "compose-host-access",
                path,
                "runs a container with access to the host's devices or processes",
                number,
                make_snippet(line),
            )


def check(tree: FileTree) -> Iterator[Finding]:
    roots = project_roots(tree)
    # Warnings for .envrc files below a project root, merged per project below.
    nested: dict[str, list[Finding]] = {}
    for path, entry in tree.entries.items():
        if entry.kind is not EntryKind.FILE or is_vendored(path) or "/.git/" in "/" + path:
            continue
        name = basename(path)
        if name == ".envrc":
            scan = _envrc
        elif _COMPOSE_FILE.fullmatch(name):
            scan = _compose
        else:
            continue
        text = read_text(tree, path)
        if text is None:
            continue
        for finding in scan(path, text):
            root = root_of(roots, path)
            if scan is _envrc and finding.severity is Severity.WARNING and parent(path) != root:
                nested.setdefault(root, []).append(finding)
            else:
                yield finding
    yield from _merge_envrc(nested)


def _merge_envrc(nested: dict[str, list[Finding]]) -> Iterator[Finding]:
    """One warning per project for .envrc files in subfolders.

    Examples and templates often hold several, and direnv runs each one only
    after `direnv allow` in that folder.
    """
    for findings in nested.values():
        findings.sort(key=lambda f: f.path)
        first = findings[0]
        if len(findings) > 1:
            first = replace(
                first,
                message=f"{first.message}. The project has {len(findings)} .envrc files in "
                "subfolders that do more than direnv's own setup, this one first",
            )
        yield first
