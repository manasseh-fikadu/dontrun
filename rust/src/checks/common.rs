//! Helpers shared by checks: picking the line to show and path tests.

use crate::finding::make_snippet;
use crate::pystr::{splitlines, strip};
use crate::re::regex;

// Text that fetches, decodes or spawns something. A command that matches is
// more telling than one that doesn't, so checks use it to raise severity or to
// choose which line to show.
regex!(
    SUSPICIOUS_RE,
    concat!(
        r"curl|wget|Invoke-WebRequest|\biwr\b|Invoke-Expression|\biex\b|https?://|base64|\beval\b|",
        r"\|\s*(ba|z|da)?sh\b|cmd(\.exe)?\b|powershell|python[0-9.]*\s+-c|\bnode\s+-e|",
        r"\bexec\(|__import__|\bsocket\b|subprocess|os\.system|os\.popen|child_process|",
        r"urllib|requests\.(get|post)|fromCharCode|\\x[0-9a-f]{2}",
    ),
    "i"
);

// Python calls that run commands, fetch, or decode hidden code. Plain URLs are
// left out: every setup.py has one in its metadata. subprocess counts only as
// a call (or an import under another name), since `import subprocess` alone
// runs nothing and many build scripts have it.
regex!(
    PY_SUSPICIOUS_RE,
    concat!(
        r"os\.system|os\.popen|os\.exec|subprocess\.\w+\s*\(|getattr\(\s*subprocess\b|",
        r"import\s+subprocess\s+as\b|",
        r"\b(Popen|check_output|check_call|getoutput|getstatusoutput)\(|pty\.spawn|\bexec\(|",
        r"\beval\(|__import__|\bsocket\b|urlopen|urllib\.request|requests\.(get|post)|httpx\.|",
        r"b64decode|marshal\.loads|zlib\.decompress|codecs\.decode|\bcompile\(|curl|wget",
    )
);

regex!(
    RAW_IP_URL_RE,
    r"\b[a-z][\w+.-]*://\d{1,3}(\.\d{1,3}){3}\b",
    "i"
);

pub fn suspicious(text: &str) -> bool {
    SUSPICIOUS_RE.is_match(text)
}

pub fn py_suspicious(text: &str) -> bool {
    PY_SUSPICIOUS_RE.is_match(text)
}

/// Every Python call that runs, fetches or decodes something.
pub fn py_suspicious_calls(text: &str) -> impl Iterator<Item = &str> {
    PY_SUSPICIOUS_RE.find_iter(text).map(|m| m.as_str())
}

pub fn has_raw_ip_url(text: &str) -> bool {
    RAW_IP_URL_RE.is_match(text)
}

// Folders that hold installed third-party code. Install scripts and test files
// in there belong to dependencies, not to the project being scanned.
const VENDOR_DIRS: [&str; 4] = [
    "node_modules",
    "site-packages",
    "dist-packages",
    "bower_components",
];

// Build caches and tool state: never project config, and often huge.
const CACHE_DIRS: [&str; 15] = [
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".cache",
    ".parcel-cache",
    "target",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "__pycache__",
];

// Folders that hold tests and test data. A rule may drop a warning here, never
// a critical finding: `npm test` and `pytest` do run code in these folders.
const TEST_DIRS: [&str; 12] = [
    "test",
    "tests",
    "__tests__",
    "spec",
    "testing",
    "e2e",
    "fixtures",
    "__fixtures__",
    "testdata",
    "test-pages",
    "vcr_cassettes",
    "cassettes",
];

/// The names of the folders that hold `path`.
pub fn folders(path: &str) -> impl Iterator<Item = &str> {
    let folder = path.rsplit_once('/').map(|(folder, _)| folder);
    folder.into_iter().flat_map(|f| f.split('/'))
}

pub fn is_test_path(path: &str) -> bool {
    folders(path).any(|part| TEST_DIRS.contains(&part.to_lowercase().as_str()))
}

pub fn is_vendored(path: &str) -> bool {
    folders(path).any(|part| VENDOR_DIRS.contains(&part))
}

pub fn in_cache_dir(path: &str) -> bool {
    folders(path).any(|part| CACHE_DIRS.contains(&part))
}

pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The folder holding `path`, as a prefix ending in `/`, or "" at the root.
pub fn parent(path: &str) -> &str {
    path.rfind('/').map_or("", |at| &path[..=at])
}

/// Choose the line to show: the first suspicious one, else the first non-comment.
pub fn pick_line(text: Option<&str>) -> (Option<usize>, Option<String>) {
    let mut first = None;
    for (i, line) in splitlines(text.unwrap_or("")).into_iter().enumerate() {
        let stripped = strip(line);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if suspicious(stripped) {
            return (Some(i + 1), Some(make_snippet(stripped)));
        }
        first.get_or_insert_with(|| (i + 1, make_snippet(stripped)));
    }
    first.map_or((None, None), |(number, snippet)| {
        (Some(number), Some(snippet))
    })
}

/// 1-based number of the first line that contains `needle`.
pub fn find_line(text: &str, needle: &str) -> Option<usize> {
    find_line_from(text, needle, 1)
}

pub fn find_line_from(text: &str, needle: &str, start: usize) -> Option<usize> {
    let lines = splitlines(text);
    let at = lines
        .iter()
        .enumerate()
        .position(|(i, line)| i + 1 >= start && line.contains(needle));
    at.map(|i| i + 1)
}

pub fn first_suspicious_line(text: &str) -> Option<(usize, String)> {
    let lines = splitlines(text);
    let at = lines.iter().position(|line| suspicious(line))?;
    Some((at + 1, make_snippet(lines[at])))
}
