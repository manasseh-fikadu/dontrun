"""Python files and settings that run code on install, test or interpreter start."""

import re
import tomllib
from collections.abc import Iterator

from dontrun.checks._common import (
    PY_SUSPICIOUS,
    RAW_IP_URL,
    as_dict,
    as_list,
    as_object,
    as_str,
    basename,
    find_line,
    is_vendored,
    parent,
)
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.tree import FileTree, read_text

KNOWN_BACKENDS = frozenset(
    {
        "setuptools.build_meta", "setuptools.build_meta:__legacy__", "hatchling.build",
        "poetry.core.masonry.api", "poetry.masonry.api", "flit_core.buildapi", "flit.buildapi",
        "pdm.backend", "pdm.pep517.api", "maturin", "scikit_build_core.build", "mesonpy",
        "uv_build", "sipbuild.api", "whey", "enscons.api", "pbr.build",
    }
)  # fmt: skip

_PYPI_HOSTS = ("pypi.org", "files.pythonhosted.org", "pypi.python.org")

_REQUIREMENTS = re.compile(r"(.*requirements.*|constraints.*)\.(txt|in)|requirements/.+\.(txt|in)")
_INDEX_OPTION = re.compile(r"^(-i|--index-url|--extra-index-url|-f|--find-links)[\s=]+(\S+)")
_SOURCE_REQ = re.compile(
    r"^(-e\s|--editable\s|git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)|\s@\s"
)


def check(tree: FileTree) -> Iterator[Finding]:
    for path in tree.entries:
        name = basename(path)
        if name.endswith(".pth"):
            yield from _pth(tree, path)
            continue
        if name in ("sitecustomize.py", "usercustomize.py"):
            yield _startup_module(path)
            continue
        if is_vendored(path):
            continue
        if name == "setup.py":
            yield from _setup_py(tree, path)
        elif name == "conftest.py":
            yield from _conftest(tree, path)
        elif name == "pyproject.toml":
            yield from _pyproject(tree, path)
        elif _REQUIREMENTS.fullmatch(path.rsplit("/", 2)[-1]) or _REQUIREMENTS.fullmatch(
            "/".join(path.rsplit("/", 2)[-2:])
        ):
            yield from _requirements(tree, path)
        elif name == "Pipfile":
            yield from _pipfile(tree, path)


def _suspicious_line(text: str) -> tuple[int, str] | None:
    for number, line in enumerate(text.splitlines(), start=1):
        if PY_SUSPICIOUS.search(line) and not line.lstrip().startswith("#"):
            return number, make_snippet(line)
    return None


def _setup_py(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    hit = _suspicious_line(text)
    cmdclass = find_line(text, "cmdclass")
    if hit is not None:
        yield Finding(
            Severity.CRITICAL,
            "setup-py",
            path,
            "pip install runs setup.py, and this line runs a command, fetches, or "
            "decodes hidden code",
            hit[0],
            hit[1],
        )
    elif cmdclass is not None:
        yield Finding(
            Severity.CRITICAL,
            "setup-py",
            path,
            "setup.py replaces install or build commands with its own code (cmdclass)",
            cmdclass,
            make_snippet(text.splitlines()[cmdclass - 1]),
        )
    else:
        yield Finding(
            Severity.WARNING,
            "setup-py",
            path,
            "pip install runs this file as Python",
        )


def _conftest(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    hit = _suspicious_line(text)
    if hit is not None:
        yield Finding(
            Severity.CRITICAL,
            "conftest",
            path,
            "pytest imports conftest.py before any test runs, and this line runs a "
            "command, fetches, or decodes hidden code",
            hit[0],
            hit[1],
        )


_VENV_DIRS = frozenset({"venv", ".venv", ".tox", ".nox"})


def _pth(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    in_site = "/site-packages/" in f"/{path}" or "/dist-packages/" in f"/{path}"
    venv = _venv_root(tree, path) if in_site else None
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.startswith(("import ", "import\t")):
            continue
        # setuptools writes namespace-package lines that call __import__, so
        # only other calls count as running something.
        runs = any(m.group(0) != "__import__" for m in PY_SUSPICIOUS.finditer(line))
        if venv is not None and not runs:
            # A committed virtualenv runs this only when someone uses it, for
            # example when an editor picks it as the project's interpreter.
            severity = Severity.WARNING
            message = f"runs when someone uses the virtualenv committed at {venv}"
        else:
            severity = Severity.CRITICAL if in_site else Severity.WARNING
            message = "Python runs import lines in .pth files at every interpreter start" + (
                "" if in_site else ", once this file lands in site-packages"
            )
        yield Finding(severity, "pth-import", path, message, number, make_snippet(line))


def _venv_root(tree: FileTree, path: str) -> str | None:
    """The committed virtualenv folder holding this site-packages file, if any."""
    parts = path.split("/")
    site = next(i for i, p in enumerate(parts) if p in ("site-packages", "dist-packages"))
    for i, part in enumerate(parts[:site]):
        if part in _VENV_DIRS:
            return "/".join(parts[: i + 1])
    for i in range(site - 1, -1, -1):
        if parts[i].lower() == "lib":
            root = "/".join(parts[:i])
            if f"{root}/pyvenv.cfg".lstrip("/") in tree.entries:
                return root or "."
    return None


def _startup_module(path: str) -> Finding:
    in_site = "/site-packages/" in f"/{path}" or "/dist-packages/" in f"/{path}"
    return Finding(
        Severity.CRITICAL if in_site else Severity.WARNING,
        "python-startup-module",
        path,
        "Python imports this module at every interpreter start when it's on the path",
    )


def _pyproject(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return  # pip refuses to build from a broken pyproject.toml

    build = as_dict(doc.get("build-system"))
    backend = as_str(build.get("build-backend"))
    if build.get("backend-path") is not None:
        yield Finding(
            Severity.CRITICAL,
            "pyproject-local-backend",
            path,
            "the build backend lives inside the project, so pip install runs project code",
            find_line(text, "backend-path"),
            make_snippet(f"build-backend = {backend}"),
        )
    elif backend and backend not in KNOWN_BACKENDS:
        yield Finding(
            Severity.WARNING,
            "pyproject-unknown-backend",
            path,
            f"pip install runs the build backend {backend!r}, which dontrun doesn't know",
            find_line(text, "build-backend"),
        )
    for req in as_list(build.get("requires")):
        if isinstance(req, str) and (" @ " in req or "://" in req):
            yield Finding(
                Severity.WARNING,
                "pyproject-build-requires-url",
                path,
                "pip install fetches a build dependency from a URL, not the index",
                find_line(text, req[:40]),
                make_snippet(req),
            )

    tool = as_dict(doc.get("tool"))
    for hook_path, hook in _hatch_hooks(as_dict(tool.get("hatch"))):
        custom = hook_path.endswith(".custom")
        plugin = hook_path.rsplit(".", 1)[-1]
        message = (
            "hatch runs a build hook from the project (hatch_build.py by default) on pip install"
            if custom
            else f"hatch runs the build hook plugin {plugin!r} on pip install"
        )
        yield Finding(
            Severity.CRITICAL if custom else Severity.WARNING,
            "hatch-build-hook",
            path,
            message,
            find_line(text, "hooks"),
            make_snippet(f"[tool.hatch.{hook_path}] {hook}"),
        )

    poetry_build = as_dict(tool.get("poetry")).get("build")
    script = as_str(poetry_build) or as_str(as_dict(poetry_build).get("script"))
    if script:
        yield Finding(
            Severity.CRITICAL,
            "poetry-build-script",
            path,
            f"poetry runs {script} on install and build",
            find_line(text, script),
        )

    if backend == "pdm.backend" and f"{parent(path)}pdm_build.py" in tree.entries:
        yield Finding(
            Severity.CRITICAL,
            "pdm-build-hook",
            f"{parent(path)}pdm_build.py",
            "pdm runs the hooks in pdm_build.py on pip install",
        )

    for index in as_list(as_dict(tool.get("uv")).get("index")):
        url = as_str(as_dict(index).get("url"))
        if url and not any(h in url for h in _PYPI_HOSTS):
            yield _index_finding(path, url, find_line(text, url))


def _hatch_hooks(hatch: dict[str, object], prefix: str = "") -> Iterator[tuple[str, object]]:
    for key, value in hatch.items():
        here = f"{prefix}{key}"
        if key == "hooks":
            for name, conf in as_dict(value).items():
                yield f"{here}.{name}", conf
        elif (nested := as_object(value)) is not None:
            yield from _hatch_hooks(nested, here + ".")


def _index_finding(path: str, url: str, line: int | None) -> Finding:
    risky = url.startswith("http://") or RAW_IP_URL.search(url) is not None
    return Finding(
        Severity.CRITICAL if risky else Severity.WARNING,
        "python-custom-index",
        path,
        "installs packages from an index other than PyPI"
        + (", over plain HTTP or a raw IP address" if risky else ""),
        line,
        make_snippet(url),
    )


def _requirements(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.split(" #", 1)[0].strip()
        if not stripped or stripped.startswith("#"):
            continue
        index = _INDEX_OPTION.match(stripped)
        if index is not None:
            url = index.group(2)
            if not any(h in url for h in _PYPI_HOSTS):
                yield _index_finding(path, url, number)
        elif stripped.startswith("--trusted-host"):
            yield Finding(
                Severity.WARNING,
                "pip-trusted-host",
                path,
                "turns off HTTPS checks for a package host",
                number,
                make_snippet(stripped),
            )
        elif _SOURCE_REQ.search(stripped):
            risky = RAW_IP_URL.search(stripped) is not None or "http://" in stripped
            yield Finding(
                Severity.CRITICAL if risky else Severity.WARNING,
                "pip-source-requirement",
                path,
                "installs from source (a repo, URL or local path), which runs its build code",
                number,
                make_snippet(stripped),
            )


def _pipfile(tree: FileTree, path: str) -> Iterator[Finding]:
    text = read_text(tree, path)
    if text is None:
        return
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    for source in as_list(doc.get("source")):
        url = as_str(as_dict(source).get("url"))
        if url and not any(h in url for h in _PYPI_HOSTS):
            yield _index_finding(path, url, find_line(text, url))
