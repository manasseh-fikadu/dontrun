"""Python files and settings that run code on install, test or interpreter start."""

import ast
import re
import tomllib
from collections.abc import Iterator
from dataclasses import replace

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
from dontrun.checks._reach import Reach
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
    reach = Reach(tree)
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
            yield from _outside(reach, path, _setup_py(tree, path))
        elif name == "conftest.py":
            yield from _conftest(tree, path)
        elif name == "pyproject.toml":
            yield from _outside(reach, path, _pyproject(tree, path))
        elif _REQUIREMENTS.fullmatch(path.rsplit("/", 2)[-1]) or _REQUIREMENTS.fullmatch(
            "/".join(path.rsplit("/", 2)[-2:])
        ):
            yield from _requirements(tree, path)
        elif name == "Pipfile":
            yield from _pipfile(tree, path)


# Rules for code that pip runs when it builds a project. Outside a project
# root they run only when someone installs inside that folder.
_BUILD_RULES = frozenset(
    {"setup-py", "pyproject-local-backend", "hatch-build-hook", "poetry-build-script",
     "pdm-build-hook"}
)  # fmt: skip


def _outside(reach: Reach, path: str, findings: Iterator[Finding]) -> Iterator[Finding]:
    """Lower build-code findings in folders a project install doesn't reach."""
    if reach.pip_reaches(path):
        yield from findings
        return
    folder = parent(path)
    for f in findings:
        if f.rule_id in _BUILD_RULES and f.severity is Severity.CRITICAL:
            f = replace(
                f,
                severity=Severity.WARNING,
                message=f"{f.message}, when someone installs inside {folder}. An install at "
                "the project root doesn't run it",
            )
        yield f


# Functions that run a command, by module. PY_SUSPICIOUS catches them as
# `subprocess.run(` or `os.system(`. These lists catch them after
# `from subprocess import run`, `from os import *` or an alias.
_RUNNERS: dict[str, frozenset[str]] = {
    "subprocess": frozenset(
        {"run", "call", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput"}
    ),
    "os": frozenset(
        {
            "system", "popen", "execl", "execle", "execlp", "execlpe", "execv", "execve",
            "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
            "spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp", "startfile",
        }
    ),
}  # fmt: skip

_FROM_IMPORT = re.compile(
    r"^[ \t]*from[ \t]+(subprocess|os)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^#\n]*))", re.MULTILINE
)
_MODULE_IMPORT = re.compile(r"^[ \t]*import[ \t]+([^#\n]+)", re.MULTILINE)


def _runner_calls(text: str) -> re.Pattern[str] | None:
    """A pattern for calls to command runners under the names this file imports them as."""
    names: set[str] = set()
    for module, listed, inline in _FROM_IMPORT.findall(text):
        for part in (listed or inline).split(","):
            words = part.split()
            if not words:
                continue
            if words[0] == "*":
                names.update(_RUNNERS[module])
            elif words[0] in _RUNNERS[module]:
                names.add(words[-1] if len(words) == 3 and words[1] == "as" else words[0])
    for imported in _MODULE_IMPORT.findall(text):
        for part in imported.split(","):
            words = part.split()
            if len(words) == 3 and words[1] == "as" and words[0] in _RUNNERS:
                names.update(f"{words[2]}.{f}" for f in _RUNNERS[words[0]])
    if not names:
        return None
    alternatives = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(rf"(?<![\w.])(?<!def )({alternatives})\s*\(")


def _suspicious_line(text: str) -> tuple[int, str] | None:
    runners = _runner_calls(text)
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        if PY_SUSPICIOUS.search(line) or (runners is not None and runners.search(line)):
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
        builder = _builder_cmdclass(text)
        yield Finding(
            Severity.WARNING if builder else Severity.CRITICAL,
            "setup-py",
            path,
            f"setup.py replaces build commands with {builder} (cmdclass)"
            if builder
            else "setup.py replaces install or build commands with its own code (cmdclass)",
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


# Build command classes from well-known packages. A cmdclass made only of
# these compiles extensions and runs no project code of its own. A subclass
# defined in setup.py is not on this list, so it stays critical.
_KNOWN_BUILDERS = frozenset(
    {
        "torch.utils.cpp_extension.BuildExtension",
        "setuptools.command.build_ext.build_ext",
        "distutils.command.build_ext.build_ext",
        "pybind11.setup_helpers.build_ext",
        "Cython.Distutils.build_ext",
        "Cython.Build.build_ext",
    }
)


def _builder_cmdclass(text: str) -> str | None:
    """The builders named, when every cmdclass value in setup.py is a known builder.

    Anything this can't follow returns None, which keeps the finding critical:
    a cmdclass built by a call, a dict changed with `.update()`, or a builder
    name that setup.py rebinds or patches.
    """
    try:
        module = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    imports: dict[str, str] = {}
    rebound: set[str] = set()  # names bound or patched other than by an import
    dicts: dict[str, list[ast.expr]] = {}
    unclear: set[str] = set()  # dict names changed in ways this doesn't follow
    values: list[ast.expr] = []
    for node in ast.walk(module):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                head = alias.name.split(".")[0]
                imports[alias.asname or head] = alias.name if alias.asname else head
        elif isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            rebound.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store | ast.Del):
            rebound.add(node.id)
        elif isinstance(node, ast.Attribute):
            base = node.value
            while isinstance(base, ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name):
                if not isinstance(node.ctx, ast.Load):
                    rebound.add(base.id)  # BuildExtension.run = ...
                unclear.add(base.id)  # cmdclass.update(...)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if isinstance(node.value, ast.Dict):
                        dicts.setdefault(target.id, []).append(node.value)
                    else:
                        unclear.add(target.id)
                elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                    dicts.setdefault(target.value.id, []).append(node.value)
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            unclear.add(node.target.id)
        elif isinstance(node, ast.keyword) and node.arg == "cmdclass":
            values.append(node.value)
    names: set[str] = set()
    todo = list(values)
    seen: set[str] = set()
    while todo:
        value = todo.pop()
        if isinstance(value, ast.Dict):
            if any(k is None for k in value.keys):
                return None  # a **spread from somewhere else
            todo.extend(value.values)
        elif isinstance(value, ast.Name) and value.id in dicts:
            if value.id in unclear:
                return None
            if value.id not in seen:
                seen.add(value.id)
                todo.extend(dicts[value.id])
        else:
            name = _qualified(value, imports, rebound)
            if name not in _KNOWN_BUILDERS:
                return None
            names.add(name.rsplit(".", 1)[-1])
    return ", ".join(sorted(names)) or None


def _qualified(node: ast.expr, imports: dict[str, str], rebound: set[str]) -> str | None:
    """`BuildExtension` or `BuildExtension.with_options(...)` as its imported full name."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr != "with_options":
            return None
        node = node.func.value
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in imports or node.id in rebound:
        return None
    return ".".join([imports[node.id], *reversed(parts)])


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
