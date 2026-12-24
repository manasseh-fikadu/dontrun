"""Patterns in file contents: downloads piped to a shell, code that runs what it
fetched, hidden or encoded code, known indicators, and files that lie about
their type.

The shady-link domains and the shapes of the decode-exec, hidden-whitespace,
name-mangling, PowerShell and reverse-shell rules follow GuardDog's source code
rules (DataDog/guarddog, Apache-2.0), rewritten as Python regexes.
"""

import base64
import binascii
import bisect
import hashlib
import ipaddress
import re
from collections.abc import Iterator
from dataclasses import replace
from itertools import chain

from dontrun.checks._common import CACHE_DIRS, SUSPICIOUS, basename, is_vendored
from dontrun.finding import Finding, Severity, make_snippet
from dontrun.indicators import ADDRESSES, DOMAINS, FILE_HASHES, STRINGS, refang
from dontrun.reftree import RefTree
from dontrun.tree import EntryKind, FileTree

# Files bigger than this only get the cheap checks: hashes and indicators.
MAX_PATTERN_SIZE = 2 * 1024 * 1024

CODE_EXT = frozenset(
    [
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".mts",
        ".cts",
        ".tsx",
        ".vue",
        ".svelte",
        ".py",
        ".pyw",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
        ".rb",
        ".pl",
        ".php",
        ".go",
        ".lua",
        ".html",
        ".htm",
    ]
)
DOC_EXT = frozenset([".md", ".markdown", ".mdx", ".rst", ".txt", ".adoc", ".org"])
LOCKFILES = frozenset(
    [
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "pdm.lock",
        "Cargo.lock",
        "go.sum",
        "composer.lock",
        "Gemfile.lock",
    ]
)
# Build output, where minified bundles legitimately use eval and long lines.
_BUILD_DIRS = frozenset({"dist", "build", "out", ".next", ".nuxt", ".svelte-kit", "coverage"})
_MINIFIED = re.compile(r"\.min\.(js|mjs|cjs|css)$|\.map$|\.bundle\.js$")

# Where installers legitimately pipe a download into a shell.
_BUILD_FILE = re.compile(
    r"(^|/)(Dockerfile[^/]*|[^/]*\.dockerfile|Containerfile|Makefile|[^/]*\.mk|Justfile|"
    r"Jenkinsfile|\.gitlab-ci\.yml|[^/]*\.ya?ml|[^/]*\.toml)$"
)

_DOWNLOAD_EXEC = re.compile(
    r"\b(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|;]*\|\s*(sudo\s+(-\S+\s+)*)?"
    r"((ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|cmd(\.exe)?|powershell|pwsh|iex)\b"
    r"|\b(ba|z)?sh\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b"
    r"|\bsh\s+<\(\s*(curl|wget)\b",
    re.IGNORECASE,
)
_REMOTE_EVAL = re.compile(
    r"\b(eval|Function)\s*\(\s*(await\s+)?(?P<obj>[\w$.\[\]'\"]{0,60})"
    r"\.(?P<attr>data|body|responseText)\b"
    r"|\.then\(\s*(eval|Function)\s*\)"
    r"|(?<![.\w])(exec|eval)\s*\([^)\n]{0,80}\b(requests\.(get|post)|urlopen|httpx\.(get|post))\b"
)
_PY_DECODE = re.compile(r"\bbase64\s*\.\s*(b64decode|decodebytes|standard_b64decode)\s*\(")
_PY_EXEC = re.compile(r"(?<![.\w])(exec|eval)\s*\(")
_JS_DECODE = re.compile(r"\batob\s*\(|Buffer\s*\.\s*from\s*\([^)]*['\"]base64['\"]")
_JS_EXEC = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")
_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/,])[A-Za-z0-9+/]{200,}={0,2}")
_URL_STOPS = frozenset(" \t\r\n'\"`()<>")
_CODE_WORDS = re.compile(
    r"\b(require|eval|exec|import|function|child_process|subprocess|powershell|curl|wget|"
    r"socket|process\.env)\b|/bin/(ba)?sh|https?://"
)
_MANGLED = re.compile(r"\b_0x[a-f0-9]{4,6}\b")
_HIDDEN = re.compile(r"\S[ \t]{200,}(?=\S)|^[ \t]{300,}(?=\S)", re.MULTILINE)
_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_POWERSHELL = re.compile(
    r"powershell[^\n]*\s-(EncodedCommand|enc|e)\s+[A-Za-z0-9+/=]{20,}"
    r"|IEX\s*\(\s*(New-Object\s+Net\.WebClient|Invoke-WebRequest|iwr)"
    r"|\(New-Object\s+Net\.WebClient\)\.Download(String|File)\s*\(",
    re.IGNORECASE,
)
_REVERSE_SHELL = re.compile(
    r"\b(ba)?sh\s+-i\s+>&\s*/dev/(tcp|udp)/"
    r"|\bn(c|cat)\s+[^\n]*-e\s+/bin/(ba)?sh"
    r"|\bdef\s+(reverse_shell|rev_shell|connect_back|backdoor)\s*\(",
    re.IGNORECASE,
)
_PY_SOCKET_SHELL = (
    re.compile(r"socket\s*\.\s*socket\s*\("),
    re.compile(r"pty\s*\.\s*spawn\s*\(|subprocess\.\w+\(\s*\[?\s*['\"]/bin/(ba)?sh"),
)
_DEAD_DROP = re.compile(
    r"api\.trongrid\.io|apilist\.tronscan|bsc-dataseed|api\.bscscan\.com|"
    r"eth_getTransactionByHash|getTransactionByHash|gettransactionbyid",
    re.IGNORECASE,
)
# From GuardDog's threat-network-outbound-shady-links rule.
_SHADY = re.compile(
    r"(?<![\w-])(bit\.ly|ngrok\.io|ngrok-free\.(app|dev)|termbin\.com|localhost\.run|"
    r"webhook\.(site|cool)|oastify\.com|burpcollaborator\.(me|net)|trycloudflare\.com|"
    r"oast\.(pro|live|site|online|fun|me)|ply\.gg|pipedream\.net|dnslog\.cn|webhook-test\.com|"
    r"typedwebhook\.tools|beeceptor\.com|discord\.com/api/webhooks|transfer\.sh|filetransfer\.io|"
    r"sendspace\.com|paste\.ee|pastebin\.com|hastebin\.com|ghostbin\.site|api\.telegram\.org|"
    r"rentry\.co|ipinfo\.io|checkip\.dyndns\.org|jsonip\.com|ipify\.org|ifconfig\.me|"
    r"files\.catbox\.moe)\b",
    re.IGNORECASE,
)
_IP_URL = re.compile(r"\b[a-z][\w+.-]*://(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE)
_STAGING = re.compile(r"\b[a-z]+://[^\s'\"<>]+?/(\d{2,5})/\1[mlw]\b", re.IGNORECASE)

_INDICATOR = re.compile(
    "|".join(
        rf"(?<![\w-]){re.escape(refang(v))}(?![\w-])"
        for v in sorted([*DOMAINS, *ADDRESSES, *STRINGS], key=len, reverse=True)
    ),
    re.IGNORECASE,
)
_INDICATOR_INFO = {refang(k).lower(): v for k, v in {**DOMAINS, **ADDRESSES, **STRINGS}.items()}

# Leading bytes of real fonts, images and other binary assets. An LFS pointer
# is checked separately.
_MAGIC: dict[str, tuple[bytes, ...]] = {
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"OTTO", b"ttcf"),
    ".otf": (b"OTTO", b"\x00\x01\x00\x00"),
    ".ttc": (b"ttcf",),
    ".png": (b"\x89PNG",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"),
    ".bmp": (b"BM",),
    ".webp": (b"RIFF",),
    ".pdf": (b"%PDF",),
    ".glb": (b"glTF",),
    ".wasm": (b"\x00asm",),
    # An ID3 tag, or the first byte of an MPEG frame header. Text can't start
    # with 0xFF, so this still catches code named .mp3.
    ".mp3": (b"ID3", b"\xff"),
}
# Signatures past the first bytes: (offset, accepted values).
_MAGIC_AT: dict[str, tuple[int, tuple[bytes, ...]]] = {".webp": (8, (b"WEBP",))}


def _real_type(data: bytes, ext: str) -> bool:
    """Whether the bytes are a real file of the type the extension names."""
    if ext == ".svg":
        # SVG is XML text: after a byte order mark and whitespace it starts
        # with a tag, an XML declaration or a comment.
        return data.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<")
    if ext == ".mp4":
        return _is_mp4(data)
    if not data.startswith(_MAGIC.get(ext, (b"",))):
        return False
    offset, values = _MAGIC_AT.get(ext, (0, (b"",)))
    return data[offset : offset + 4].startswith(values)


def _is_mp4(data: bytes) -> bool:
    """Whether the bytes start with an MP4 box: a 4-byte size, then a 4-letter type.

    The size can't be more than the file, or it's 0 (to the end) or 1 (a
    64-bit size follows). Text starts with printable bytes, which make a
    size of 512 MiB or more, so code named .mp4 fails this.
    """
    size = int.from_bytes(data[:4], "big")
    box = data[4:8]
    if len(box) < 4 or not all(0x20 <= b < 0x7F for b in box):
        return False
    return size in (0, 1) or 8 <= size <= len(data)


_TYPED_EXT = frozenset({*_MAGIC, *_MAGIC_AT, ".svg", ".mp4"})


_LFS_POINTER = b"version https://git-lfs.github.com/spec/"


def check(tree: FileTree) -> Iterator[Finding]:
    memo = tree.content_memo if isinstance(tree, RefTree) else None
    links: dict[str, list[Finding]] = {}
    for path, entry in tree.entries.items():
        if entry.kind is not EntryKind.FILE or is_vendored(path) or _in_git_dir(path):
            continue
        if any(part in CACHE_DIRS for part in path.split("/")[:-1]):
            continue
        if basename(path) in LOCKFILES:
            continue
        key = tree.blob_id(path) if isinstance(tree, RefTree) else None
        if memo is not None and key is not None and key in memo:
            # Same file contents on another branch: reuse the result.
            yield from _hold_links([replace(f, path=path) for f in memo[key]], links)
            continue
        data = tree.read(path)
        found = [] if data is None else _one_per_line(list(_check_file(path, data)))
        if memo is not None and key is not None:
            memo[key] = found
        yield from _hold_links(found, links)
    yield from _merge_links(links)


def _hold_links(found: list[Finding], links: dict[str, list[Finding]]) -> Iterator[Finding]:
    """Yield findings, keeping shady-link ones back in `links` by message."""
    for f in found:
        if f.rule_id == "content-shady-link":
            links.setdefault(f.message, []).append(f)
        else:
            yield f


def _merge_links(links: dict[str, list[Finding]]) -> Iterator[Finding]:
    """One shady-link finding per domain, naming how many other files have it."""
    for message, found in links.items():
        first, *rest = sorted(found, key=lambda f: f.path)
        if len(rest) == 1:
            first = replace(first, message=f"{message}; 1 other file also links to it")
        elif rest:
            first = replace(first, message=f"{message}; {len(rest)} other files also link to it")
        yield first


def _one_per_line(found: list[Finding]) -> list[Finding]:
    """Drop a warning on a line that already has a critical finding."""
    critical = {f.line for f in found if f.severity is Severity.CRITICAL and f.line is not None}
    return [f for f in found if f.severity is Severity.CRITICAL or f.line not in critical]


def _in_git_dir(path: str) -> bool:
    return ".git" in path.split("/")[:-1]


def _check_file(path: str, data: bytes) -> Iterator[Finding]:
    digest = hashlib.sha256(data).hexdigest()
    if digest in FILE_HASHES:
        yield Finding(
            Severity.CRITICAL,
            "ioc-file-hash",
            path,
            f"matches a known sample: {FILE_HASHES[digest]}",
            snippet=f"sha256 {digest}",
        )

    ext = _ext(path)
    if ext in _TYPED_EXT and data and not _real_type(data, ext):
        yield from _fake_type(path, data, ext)
        return

    if b"\0" in data[:8192]:
        return  # binary
    text = data.decode("utf-8", errors="replace")
    kind = _kind(path, text)
    if kind == "doc":
        return

    yield from _indicators(path, text)
    if len(data) > MAX_PATTERN_SIZE:
        return
    built = _MINIFIED.search(path) is not None or any(
        part in _BUILD_DIRS for part in path.split("/")[:-1]
    )
    if built:  # bundles and source maps legitimately use eval, atob and long lines
        return
    found = chain(_patterns(path, text, kind), _read_exec(path, text))
    if _is_fixture_data(path):
        found = _soften(found, None, "the file is test fixture data")
    elif _is_bundle(path, len(data), text):
        found = _soften(found, _BUNDLE_RULES, "the file is a minified bundle")
    yield from found


# Test fixture data: saved pages, recorded HTTP responses and parser test
# data. Test runners load these files as data and don't run them. An attacker
# gains little by putting a payload here: something must still load and run
# it, and that loader is a code file, which keeps full severity. Code files
# in test folders keep full severity too, because npm test and pytest run them.
_FIXTURE_DIRS = frozenset(
    {"fixtures", "__fixtures__", "testdata", "test-pages", "vcr_cassettes", "cassettes"}
)
_FIXTURE_EXT = frozenset({".html", ".htm", ".json", ".yml", ".yaml", ".xml"})

# A large file with long lines is a minified bundle, where decode calls, eval
# and bidi characters in string data are normal. Padding a payload past this
# size only lowers these two rules. The other rules keep full severity.
_BUNDLE_SIZE = 256 * 1024
_BUNDLE_LINE = 500
_BUNDLE_RULES = frozenset({"content-decode-exec", "content-bidi"})


def _is_fixture_data(path: str) -> bool:
    folders = path.split("/")[:-1]
    return _ext(path) in _FIXTURE_EXT and any(part in _FIXTURE_DIRS for part in folders)


def _is_bundle(path: str, size: int, text: str) -> bool:
    if ".config." in basename(path) or any(p in (".vscode", ".cursor") for p in path.split("/")):
        return False  # tools load these on their own
    return size >= _BUNDLE_SIZE and len(text) / (text.count("\n") + 1) >= _BUNDLE_LINE


def _soften(found: Iterator[Finding], rules: frozenset[str] | None, why: str) -> Iterator[Finding]:
    """Turn critical findings of `rules` (all content rules if None) into warnings."""
    for f in found:
        if f.severity is Severity.CRITICAL and (rules is None or f.rule_id in rules):
            f = replace(f, severity=Severity.WARNING, message=f"{f.message}; {why}")
        yield f


def _ext(path: str) -> str:
    name = basename(path).lower()
    return name[name.rfind(".") :] if "." in name else ""


def _kind(path: str, text: str) -> str:
    ext = _ext(path)
    if ext in DOC_EXT:
        return "doc"
    if ext in CODE_EXT or text.startswith("#!"):
        return "code"
    if _BUILD_FILE.search(path):
        return "build"
    return "other"


def _line_at(text: str, pos: int) -> tuple[int, str]:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start : end if end != -1 else len(text)]
    return text.count("\n", 0, pos) + 1, line


def _finding(
    severity: Severity, rule: str, path: str, message: str, text: str, pos: int, excerpt: str = ""
) -> Finding:
    number, line = _line_at(text, pos)
    return Finding(severity, rule, path, message, number, make_snippet(excerpt or line))


def _indicators(path: str, text: str) -> Iterator[Finding]:
    seen: set[str] = set()
    for m in _INDICATOR.finditer(text):
        value = m.group(0).lower()
        if value in seen:
            continue
        seen.add(value)
        yield _finding(
            Severity.CRITICAL,
            "ioc-indicator",
            path,
            f"names known Contagious Interview infrastructure: {_INDICATOR_INFO[value]}",
            text,
            m.start(),
        )
    m = _STAGING.search(text)
    if m:
        yield _finding(
            Severity.CRITICAL,
            "ioc-staging-path",
            path,
            "URL has the numbered macOS/Linux/Windows payload path these campaigns use",
            text,
            m.start(),
        )


def _patterns(path: str, text: str, kind: str) -> Iterator[Finding]:
    yield from _download_exec(path, text)

    yield from _remote_eval(path, text)

    yield from _decode_exec(path, text)
    yield from _encoded_payload(path, text)

    mangled = set(_MANGLED.findall(text))
    if len(mangled) >= 5:
        m = _MANGLED.search(text)
        assert m is not None
        yield _finding(
            Severity.CRITICAL,
            "content-js-obfuscation",
            path,
            f"has {len(mangled)} obfuscator-style names such as {m.group(0)}",
            text,
            m.start(),
            m.group(0),
        )

    yield from _hidden_code(path, text)

    if kind != "other" or path.endswith((".json", ".jsonc")):
        yield from _bidi(path, text)
    yield from _powershell(path, text)

    m = _REVERSE_SHELL.search(text)
    if m is None and _PY_SOCKET_SHELL[0].search(text):
        m = _PY_SOCKET_SHELL[1].search(text)
    if m is not None:
        yield _finding(
            Severity.CRITICAL,
            "content-reverse-shell",
            path,
            "opens a shell for a remote machine",
            text,
            m.start(),
        )

    if (m := _DEAD_DROP.search(text)) is not None and _JS_EXEC.search(text):
        yield _finding(
            Severity.CRITICAL,
            "content-blockchain-dead-drop",
            path,
            "reads blockchain transactions and also uses eval or new Function",
            text,
            m.start(),
        )

    if kind in ("code", "build", "other"):
        for m in _SHADY.finditer(text):
            # A link in a comment fetches nothing.
            if _is_comment(_line_at(text, m.start())[1]):
                continue
            yield _finding(
                Severity.WARNING,
                "content-shady-link",
                path,
                f"links to {m.group(0).lower()}, a service malware uses to fetch payloads or "
                "send data",
                text,
                m.start(),
            )
            break
        for m in _IP_URL.finditer(text):
            try:
                address = ipaddress.ip_address(m.group(1))
            except ValueError:
                continue
            if (
                address.is_global
                and str(address) not in _WELL_KNOWN_IPS
                and _INDICATOR.search(m.group(0)) is None
            ):
                yield _finding(
                    Severity.WARNING,
                    "content-raw-ip-url",
                    path,
                    f"has a URL with the public IP address {address}",
                    text,
                    m.start(),
                )
                break


# Public DNS resolvers and common placeholder addresses. Nobody hosts a
# payload on a public resolver, and a DNS-over-HTTPS URL fetches no code.
_WELL_KNOWN_IPS = frozenset(
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "208.67.222.222", "208.67.220.220", "1.2.3.4", "93.184.216.34",
    }
)  # fmt: skip

_COMMENT = ("//", "#", "*", "/*", "<!--", "--")


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(_COMMENT)


def _download_exec(path: str, text: str) -> Iterator[Finding]:
    # HTML can't pipe anything into a shell; a page that shows an install
    # command is documentation. Workflows under .github/ and actions run on
    # CI runners, not on the machine of someone who clones, installs or opens
    # the project, so an attacker gains nothing there against that person.
    if _ext(path) in (".html", ".htm") or basename(path) in ("action.yml", "action.yaml"):
        return
    if ".github" in path.split("/")[:-1]:
        return
    warning: re.Match[str] | None = None
    for m in _DOWNLOAD_EXEC.finditer(text):
        _, line = _line_at(text, m.start())
        if _is_comment(line):
            continue  # a usage note at the top of an install script
        why = _risky_url(line)
        if why is None:
            warning = warning or m
            continue
        yield _finding(
            Severity.CRITICAL,
            "content-download-exec",
            path,
            "pipes a download into a shell or interpreter, which runs whatever the server sends"
            f"; the URL is {why}",
            text,
            m.start(),
        )
        return
    if warning is not None:
        yield _finding(
            Severity.WARNING,
            "content-download-exec",
            path,
            "pipes a download into a shell or interpreter, which runs whatever the server sends",
            text,
            warning.start(),
        )


_URL = re.compile(r"\b(https?)://([^\s/'\"`:)]+)", re.IGNORECASE)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "[::1]"})  # noqa: S104


def _risky_url(line: str, plain_http: bool = True) -> str | None:
    """Why a URL on this line is worth more than a warning, or None.

    With `plain_http` false, plain HTTP to a remote host doesn't count.
    """
    if _INDICATOR.search(line):
        return "a known indicator"
    if _STAGING.search(line):
        return "a campaign staging path"
    if _SHADY.search(line):
        return "a shady service"
    for scheme, host in _URL.findall(line):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and address.is_global:
            return "a raw public IP address"
        local = host.lower() in _LOCAL_HOSTS or (address is not None and not address.is_global)
        if plain_http and scheme.lower() == "http" and not local:
            return "plain HTTP"
    return None


# How far apart, in lines, a decode call and an exec call may be.
_NEAR = 5  # critical: the decoded text is run right away
_FAR = 20  # warning: further apart, the two are usually unrelated
_LITERAL_ARG = re.compile(r"""\s*b?['"]([A-Za-z0-9+/]{8,}={0,2})['"]""")
_FETCH_CALL = re.compile(r"\b(axios(\.\w+)?|fetch|https?\.get|request)\s*\(")


def _hidden_code(path: str, text: str) -> Iterator[Finding]:
    warning: tuple[re.Match[str], str] | None = None
    for m in _HIDDEN.finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.start())
        line = text[start : end if end != -1 else len(text)]
        hidden = line.lstrip()
        hidden = hidden[hidden.find(" " * 50) :].strip() if " " * 50 in hidden else hidden
        if SUSPICIOUS.search(hidden) or _JS_EXEC.search(hidden) or _PY_EXEC.search(hidden):
            yield _hidden_finding(Severity.CRITICAL, path, text, m, hidden)
            return
        if warning is None and _looks_like_code(hidden) and not _block_indent(text, start, m):
            warning = (m, hidden)
    if warning is not None:
        yield _hidden_finding(Severity.WARNING, path, text, *warning)


def _hidden_finding(
    severity: Severity, path: str, text: str, m: re.Match[str], hidden: str
) -> Finding:
    number = text.count("\n", 0, m.start()) + 1
    return Finding(
        severity,
        "content-hidden-code",
        path,
        f"line {number} has code after {len(m.group(0))} characters of whitespace, "
        "past the edge of most editors",
        number,
        make_snippet(hidden),
    )


def _looks_like_code(hidden: str) -> bool:
    """Whether text after a long gap could do something: not a comment, table or word."""
    if hidden.startswith(("//", "#", "/*", "<!--")):
        return False  # an aligned trailing comment
    return _CODE_WORDS.search(hidden) is not None or "(" in hidden or "=" in hidden


def _block_indent(text: str, start: int, m: re.Match[str]) -> bool:
    """Whether a deeply indented line sits in a block indented about as deep."""
    if not m.group(0)[0].isspace():
        return False  # a gap inside the line, not an indent
    end = start - 1
    while end > 0:
        prev_start = text.rfind("\n", 0, end) + 1
        prev = text[prev_start:end]
        if prev.strip():
            indent = len(prev) - len(prev.lstrip())
            return abs(indent - len(m.group(0))) <= 40
        end = prev_start - 1
    return False


def _remote_eval(path: str, text: str) -> Iterator[Finding]:
    warning: re.Match[str] | None = None
    for m in _REMOTE_EVAL.finditer(text):
        if m.group("attr") == "body":
            owner = m.group("obj").rsplit(".", 1)[-1]
            if owner == "document":
                continue  # the page's own DOM, not a response
            if owner in ("req", "request"):
                # Code sent in a request, as a dev server or a web shell runs it.
                warning = warning or m
                continue
        yield _finding(
            Severity.CRITICAL,
            "content-remote-eval",
            path,
            "runs code it fetched over the network",
            text,
            m.start(),
        )
        return
    if warning is not None:
        yield _finding(
            Severity.WARNING,
            "content-remote-eval",
            path,
            "runs code sent in an HTTP request, if someone starts this server",
            text,
            warning.start(),
        )


_BIDI_EMBED = frozenset("\u202a\u202b\u202d\u202e")  # LRE, RLE, LRO, RLO
_BIDI_ISOLATE = frozenset("\u2066\u2067\u2068")  # LRI, RLI, FSI


def _bidi(path: str, text: str) -> Iterator[Finding]:
    """Critical when a line leaves a bidi control open, a warning when all close."""
    first: re.Match[str] | None = None
    pos = 0
    while (m := _BIDI.search(text, pos)) is not None:
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.start())
        end = len(text) if end == -1 else end
        if not _bidi_closed(_BIDI.findall(text, start, end)):
            yield _finding(
                Severity.CRITICAL,
                "content-bidi",
                path,
                f"has the bidirectional control character U+{ord(m.group(0)):04X}, which makes "
                "code display differently from how it runs",
                text,
                m.start(),
            )
            return
        first = first or m
        pos = end + 1
    if first is not None:
        yield _finding(
            Severity.WARNING,
            "content-bidi",
            path,
            f"has the bidirectional control character U+{ord(first.group(0)):04X}; every one "
            "on the line is closed on the same line, as in test strings",
            text,
            first.start(),
        )


def _bidi_closed(chars: list[str]) -> bool:
    """Whether every embedding, override and isolate in one line is closed in it.

    PDF closes an embedding or override, and PDI closes an isolate and anything
    opened inside it. Trojan Source lines leave one open to the end of the line.
    """
    stack: list[str] = []
    for c in chars:
        if c in _BIDI_EMBED:
            stack.append("e")
        elif c in _BIDI_ISOLATE:
            stack.append("i")
        elif c == "\u202c":  # PDF
            if not stack or stack[-1] != "e":
                return False
            stack.pop()
        else:  # PDI
            if "i" not in stack:
                return False
            while stack.pop() != "i":
                pass
    return not stack


# The installer command from chocolatey.org. Someone who controls that site
# could serve a payload, so it stays a warning rather than a skip.
_CHOCOLATEY = re.compile(r"https://(community\.)?chocolatey\.org/install\.ps1", re.IGNORECASE)
_ANY_URL = re.compile(r"https?://[^\s'\"()]+", re.IGNORECASE)


def _powershell(path: str, text: str) -> Iterator[Finding]:
    warning: re.Match[str] | None = None
    for m in _POWERSHELL.finditer(text):
        _, line = _line_at(text, m.start())
        urls = _ANY_URL.findall(line)
        encoded = m.group(1) is not None
        if not encoded and urls and all(_CHOCOLATEY.fullmatch(u) for u in urls):
            warning = warning or m
            continue
        yield _finding(
            Severity.CRITICAL,
            "content-powershell-cradle",
            path,
            "runs an encoded or downloaded PowerShell command",
            text,
            m.start(),
        )
        return
    if warning is not None:
        yield _finding(
            Severity.WARNING,
            "content-powershell-cradle",
            path,
            "downloads and runs the official Chocolatey installer",
            text,
            warning.start(),
        )


def _decode_exec(path: str, text: str) -> Iterator[Finding]:
    starts = [0, *(m.end() for m in re.finditer("\n", text))]
    fetches = _FETCH_CALL.search(text) is not None
    found = [
        f
        for decode, execute in ((_PY_DECODE, _PY_EXEC), (_JS_DECODE, _JS_EXEC))
        if (f := _decode_exec_one(path, text, starts, fetches, decode, execute)) is not None
    ]
    if found:
        yield max(found, key=lambda f: f.severity)


def _decode_exec_one(
    path: str,
    text: str,
    starts: list[int],
    fetches: bool,
    decode: re.Pattern[str],
    execute: re.Pattern[str],
) -> Finding | None:
    """The finding for the decode call nearest to an exec call, if any is near."""
    execs = [bisect.bisect_right(starts, m.start()) for m in execute.finditer(text)]
    if not execs:
        return None
    warning: Finding | None = None
    for d in decode.finditer(text):
        number = bisect.bisect_right(starts, d.start())
        line = text[starts[number - 1] : starts[number] - 1 if number < len(starts) else None]
        i = bisect.bisect_left(execs, number)
        gap = min(abs(execs[j] - number) for j in (i - 1, i) if 0 <= j < len(execs))
        away = f"{gap} line{'s' if gap > 1 else ''} away"
        if gap == 0:
            message = "decodes base64 and runs it"
        elif gap <= _NEAR:
            message = f"decodes base64 and runs it {away}"
        elif fetches and _decodes_to_url(text, d):
            message = "decodes a hidden URL, fetches it and calls eval or exec"
        else:
            if gap <= _FAR and warning is None:
                warning = Finding(
                    Severity.WARNING,
                    "content-decode-exec",
                    path,
                    f"decodes base64 and calls eval or exec {away}",
                    number,
                    make_snippet(line),
                )
            continue
        return Finding(
            Severity.CRITICAL, "content-decode-exec", path, message, number, make_snippet(line)
        )
    return warning


def _decodes_to_url(text: str, decode: re.Match[str]) -> bool:
    """Whether this decode call's argument is a base64 literal of a URL."""
    m = _LITERAL_ARG.match(text, text.find("(", decode.start()) + 1)
    if m is None:
        return False
    blob = m.group(1)
    try:
        plain = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return False
    return plain.startswith((b"http://", b"https://"))


def _encoded_payload(path: str, text: str) -> Iterator[Finding]:
    for i, m in enumerate(_BASE64_BLOB.finditer(text)):
        if i >= 20:
            return
        before = text[max(0, m.start() - 40) : m.start()]
        if "base64," in before:
            continue  # a data: URI, usually an image or a source map
        if "://" in _token_before(text, m.start()):
            # Part of a URL, such as a playground link. Code that decodes and
            # runs it still needs a decode call, which content-decode-exec checks.
            continue
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            plain = decoded.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(c.isprintable() or c in "\n\r\t" for c in plain)
        if printable < 0.95 * len(plain) or not _is_code(plain):
            continue
        yield _finding(
            Severity.CRITICAL,
            "content-encoded-payload",
            path,
            f"has a {len(blob)}-character base64 string that decodes to code",
            text,
            m.start(),
            plain,
        )
        return


def _token_before(text: str, pos: int) -> str:
    """The run of characters right before `pos` that could belong to one URL."""
    start = pos
    while start > 0 and pos - start < 2000 and text[start - 1] not in _URL_STOPS:
        start -= 1
    return text[start:pos]


def _is_code(plain: str) -> bool:
    """Whether decoded base64 text looks like code rather than data."""
    head = plain.lstrip("\ufeff \t\r\n")[:20].lower()
    if head.startswith(("<!doctype", "<html", "<?xml")):
        # A saved page or an XML reply, as in recorded HTTP responses. A page
        # only runs in a browser, and code that decodes it to run it still
        # needs a decode call, which content-decode-exec checks.
        return False
    words = [w.group(0) for w in _CODE_WORDS.finditer(plain)]
    if not words:
        return False
    if all(w.startswith("http") for w in words):
        # JSON, XML and JWTs carry URLs all the time, and old pages still
        # link over plain HTTP. A URL alone counts only when it is a known
        # indicator, a staging path, a shady service or a raw public IP.
        return _risky_url(plain, plain_http=False) is not None
    return True


# Image formats that browsers and image libraries open whatever the extension.
_IMAGE_EXT = frozenset({".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp"})


def _is_image(data: bytes) -> bool:
    """Whether the bytes start like a PNG, JPEG, GIF, ICO, BMP or WebP image."""
    if data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a")):
        return True
    if data.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00")):
        return True
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return True
    # "BM" alone could start a line of code, so also need the four reserved
    # header bytes, which are zero in real BMP files and can't be in source text.
    return data[:2] == b"BM" and data[6:10] == b"\x00" * 4


def _fake_type(path: str, data: bytes, ext: str) -> Iterator[Finding]:
    if data.startswith(_LFS_POINTER):
        return  # a Git LFS pointer, fetched later by git lfs
    if ext in _IMAGE_EXT and _is_image(data):
        # A JPEG named .png or a PNG named .ico is a real image either way.
        # Fonts stay strict: a font loader doesn't accept another format.
        return
    if len(data) < 64 and not _text_has_code(data.decode("utf-8", errors="replace")):
        return  # a placeholder such as "x" or "png", too small to hold a payload
    head = data[:4096]
    looks_text = b"\0" not in head
    text = head.decode("utf-8", errors="replace") if looks_text else ""
    code = looks_text and _text_has_code(text)
    encoding = None if code or not looks_text else _encoded_code(text)
    if code:
        why = "; it's text that looks like code"
    elif encoding:
        why = f"; it's {encoding} text that decodes to code"
    else:
        why = ""
    yield Finding(
        Severity.CRITICAL if why else Severity.WARNING,
        "fake-file-type",
        path,
        f"is named {ext} but its bytes aren't a {ext[1:]} file{why}",
        1 if looks_text else None,
        make_snippet(text.splitlines()[0]) if looks_text and text.strip() else None,
    )


def _text_has_code(text: str) -> bool:
    return bool(_CODE_WORDS.search(text) or _MANGLED.search(text) or SUSPICIOUS.search(text))


_HEX_TEXT = re.compile(r"[0-9a-fA-F\s]+")
_BASE64_TEXT = re.compile(r"[A-Za-z0-9+/_\-\s]+={0,2}\s*")


def _encoded_code(text: str) -> str | None:
    """ "hex" or "base64" if the text is only that encoding and decodes to code."""
    compact = re.sub(r"\s", "", text)
    if len(compact) < 32:
        return None
    if _HEX_TEXT.fullmatch(text):
        encoding, decoded = "hex", bytes.fromhex(compact[: len(compact) // 2 * 2])
    elif _BASE64_TEXT.fullmatch(text):
        body = compact.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            decoded = base64.b64decode(body[: len(body) // 4 * 4], validate=True)
        except (binascii.Error, ValueError):
            return None
        encoding = "base64"
    else:
        return None
    plain = decoded.decode("utf-8", errors="replace")
    printable = sum(c.isprintable() or c in "\n\r\t" for c in plain)
    if printable < 0.95 * len(plain) or not _text_has_code(plain):
        return None
    return encoding


_READ_FILE = re.compile(r"\breadFile(Sync)?\s*\(")
# The global eval, not a method such as page.eval in a browser test.
_RUN_CODE = re.compile(r"(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*runIn\w*\s*\(")
_JS_EXT = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ""})
# A path that names a font, image, 3D model or media file. Nothing honest
# reads one of these to run it as code.
_ASSET_PATH = re.compile(
    r"""[\w./-]+\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|bmp|webp|svg|glb|gltf|obj|fbx|"""
    r"""mp3|mp4|wav|ogg|webm)(?=['"`])""",
    re.IGNORECASE,
)


def _read_exec(path: str, text: str) -> Iterator[Finding]:
    """A JavaScript file that reads a file and runs code with eval, new Function or vm.

    Critical when a read names an asset. Otherwise a warning, and only when
    the code runs within 10 lines after a read, as in a loader. Test runners
    and build scripts that read a file and eval something far away stay quiet.
    Files with no extension count too, since `node file` runs them.
    """
    if _ext(path) not in _JS_EXT:
        return
    runs = list(_RUN_CODE.finditer(text))
    reads = list(_READ_FILE.finditer(text)) if runs else []
    if not reads:
        return
    asset = next(
        (a for m in reads if (a := _ASSET_PATH.search(_call_args(text, m.end()))) is not None),
        None,
    )
    if asset is not None:
        run = runs[0]
    else:
        read_lines = [text.count("\n", 0, m.start()) for m in reads]
        near = (
            r
            for r in runs
            if any(0 <= text.count("\n", 0, r.start()) - n <= 10 for n in read_lines)
        )
        if (run := next(near, None)) is None:
            return
    yield _finding(
        Severity.CRITICAL if asset else Severity.WARNING,
        "content-read-exec",
        path,
        f"reads {asset.group(0)}, a file named like an asset, and runs code with "
        f"{run.group(0).rstrip('(').strip()}"
        if asset
        else f"reads a file and runs code with {run.group(0).rstrip('(').strip()} "
        "a few lines later",
        text,
        run.start(),
    )


def _call_args(text: str, start: int) -> str:
    """The text of a call's arguments, from just after its "(" to the matching ")"."""
    depth = 1
    for i in range(start, min(len(text), start + 500)):
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:i]
    return text[start : start + 500]
