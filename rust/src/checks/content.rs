//! Patterns in file contents: downloads piped to a shell, code that runs what
//! it fetched, hidden or encoded code, known indicators, and files that lie
//! about their type.
//!
//! The rules and their sources are described in `src/dontrun/checks/content.py`.
//! Positions are byte offsets here. Lengths that a rule compares or prints are
//! in characters, as in Python.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use indexmap::IndexMap;
use sha2::{Digest, Sha256};

use super::common::{basename, folders, in_cache_dir, is_vendored, suspicious};
use crate::finding::{Finding, Severity, make_snippet};
use crate::gitobjects::hex;
use crate::indicators::{ADDRESSES, DOMAINS, FILE_HASHES, STRINGS, refang};
use crate::pystr::{decode, head, is_printable, is_space, lstrip, splitlines, strip};
use crate::re::{self, Re, regex, regex_full, regex_match};
use crate::tree::FileTree;

// Files bigger than this only get the cheap checks: hashes and indicators.
const MAX_PATTERN_SIZE: usize = 2 * 1024 * 1024;

const CODE_EXT: [&str; 28] = [
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte", ".py", ".pyw",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".rb", ".pl", ".php",
    ".go", ".lua", ".html", ".htm",
];
const DOC_EXT: [&str; 7] = [".md", ".markdown", ".mdx", ".rst", ".txt", ".adoc", ".org"];
const LOCKFILES: [&str; 14] = [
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
];
// Build output, where minified bundles legitimately use eval and long lines.
const BUILD_DIRS: [&str; 7] = [
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "coverage",
];
regex!(MINIFIED, r"\.min\.(js|mjs|cjs|css)$|\.map$|\.bundle\.js$");

// Where installers legitimately pipe a download into a shell.
regex!(
    BUILD_FILE,
    concat!(
        r"(^|/)(Dockerfile[^/]*|[^/]*\.dockerfile|Containerfile|Makefile|[^/]*\.mk|Justfile|",
        r"Jenkinsfile|\.gitlab-ci\.yml|[^/]*\.ya?ml|[^/]*\.toml)$"
    )
);

regex!(
    DOWNLOAD_EXEC,
    concat!(
        r"\b(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|;]*\|\s*(sudo\s+(-\S+\s+)*)?",
        r"((ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|cmd(\.exe)?|powershell|pwsh|iex)\b",
        r#"|\b(ba|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b"#,
        r"|\bsh\s+<\(\s*(curl|wget)\b"
    ),
    "i"
);
regex!(
    REMOTE_EVAL,
    concat!(
        r#"\b(eval|Function)\s*\(\s*(await\s+)?(?P<obj>[\w$.\[\]'"]{0,60})"#,
        r"\.(?P<attr>data|body|responseText)\b",
        r"|\.then\(\s*(eval|Function)\s*\)",
        r"|(?<![.\w])(exec|eval)\s*\([^)\n]{0,80}\b(requests\.(get|post)|urlopen|httpx\.(get|post))\b"
    )
);
regex!(
    PY_DECODE,
    r"\bbase64\s*\.\s*(b64decode|decodebytes|standard_b64decode)\s*\("
);
regex!(PY_EXEC, r"(?<![.\w])(exec|eval)\s*\(");
regex!(
    JS_DECODE,
    r#"\batob\s*\(|Buffer\s*\.\s*from\s*\([^)]*['"]base64['"]"#
);
regex!(JS_EXEC, r"\beval\s*\(|\bnew\s+Function\s*\(");
regex!(BASE64_BLOB, r"(?<![A-Za-z0-9+/,])[A-Za-z0-9+/]{200,}={0,2}");
const URL_STOPS: &str = " \t\r\n'\"`()<>";
regex!(
    CODE_WORDS,
    concat!(
        r"\b(require|eval|exec|import|function|child_process|subprocess|powershell|curl|wget|",
        r"socket|process\.env)\b|/bin/(ba)?sh|https?://"
    )
);
regex!(MANGLED, r"\b_0x[a-f0-9]{4,6}\b");
regex!(HIDDEN, r"\S[ \t]{200,}(?=\S)|^[ \t]{300,}(?=\S)", "m");
regex!(BIDI, r"[\u202a-\u202e\u2066-\u2069]");
regex!(
    POWERSHELL,
    concat!(
        r"powershell[^\n]*\s-(EncodedCommand|enc|e)\s+[A-Za-z0-9+/=]{20,}",
        r"|IEX\s*\(\s*(New-Object\s+Net\.WebClient|Invoke-WebRequest|iwr)",
        r"|\(New-Object\s+Net\.WebClient\)\.Download(String|File)\s*\("
    ),
    "i"
);
regex!(
    REVERSE_SHELL,
    concat!(
        r"\b(ba)?sh\s+-i\s+>&\s*/dev/(tcp|udp)/",
        r"|\bn(c|cat)\s+[^\n]*-e\s+/bin/(ba)?sh",
        r"|\bdef\s+(reverse_shell|rev_shell|connect_back|backdoor)\s*\("
    ),
    "i"
);
regex!(PY_SOCKET, r"socket\s*\.\s*socket\s*\(");
regex!(
    PY_SHELL,
    r#"pty\s*\.\s*spawn\s*\(|subprocess\.\w+\(\s*\[?\s*['"]/bin/(ba)?sh"#
);
regex!(
    DEAD_DROP,
    concat!(
        r"api\.trongrid\.io|apilist\.tronscan|bsc-dataseed|api\.bscscan\.com|",
        r"eth_getTransactionByHash|getTransactionByHash|gettransactionbyid"
    ),
    "i"
);
// From GuardDog's threat-network-outbound-shady-links rule.
regex!(
    SHADY,
    concat!(
        r"(?<![\w-])(bit\.ly|ngrok\.io|ngrok-free\.(app|dev)|termbin\.com|localhost\.run|",
        r"webhook\.(site|cool)|oastify\.com|burpcollaborator\.(me|net)|trycloudflare\.com|",
        r"oast\.(pro|live|site|online|fun|me)|ply\.gg|pipedream\.net|dnslog\.cn|webhook-test\.com|",
        r"typedwebhook\.tools|beeceptor\.com|discord\.com/api/webhooks|transfer\.sh|filetransfer\.io|",
        r"sendspace\.com|paste\.ee|pastebin\.com|hastebin\.com|ghostbin\.site|api\.telegram\.org|",
        r"rentry\.co|ipinfo\.io|checkip\.dyndns\.org|jsonip\.com|ipify\.org|ifconfig\.me|",
        r"files\.catbox\.moe)\b"
    ),
    "i"
);
regex!(
    IP_URL,
    r"\b[a-z][\w+.-]*://(\d{1,3}(?:\.\d{1,3}){3})\b",
    "i"
);
regex!(
    STAGING,
    r#"\b[a-z]+://[^\s'"<>]+?/(\d{2,5})/\1[mlw]\b"#,
    "i"
);

static INDICATOR: LazyLock<Re> = LazyLock::new(|| {
    let all = DOMAINS.iter().chain(ADDRESSES).chain(STRINGS);
    let mut values: Vec<&str> = all.map(|(value, _)| *value).collect();
    values.sort_by_key(|v| Reverse(v.chars().count()));
    let one = |v: &&str| format!(r"(?<![\w-]){}(?![\w-])", re::escape(&refang(v)));
    re::compile(&values.iter().map(one).collect::<Vec<_>>().join("|"), "i")
});
static INDICATOR_INFO: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| {
    let all = DOMAINS.iter().chain(ADDRESSES).chain(STRINGS);
    all.map(|(value, about)| (refang(value).to_lowercase(), *about))
        .collect()
});

#[cfg(feature = "test-hooks")]
fn known_sample(digest: &str) -> Option<String> {
    let extra = std::env::var("DONTRUN_TEST_HASHES").unwrap_or_default();
    let extra = extra.lines().filter_map(|l| l.split_once('\t'));
    extra
        .chain(FILE_HASHES.iter().copied())
        .find(|(h, _)| *h == digest)
        .map(|(_, a)| a.into())
}

#[cfg(not(feature = "test-hooks"))]
fn known_sample(digest: &str) -> Option<String> {
    FILE_HASHES
        .iter()
        .find(|(h, _)| *h == digest)
        .map(|(_, about)| about.to_string())
}

/// Leading bytes of real fonts, images and other binary assets. An LFS
/// pointer is checked separately.
fn magic(ext: &str) -> Option<&'static [&'static [u8]]> {
    Some(match ext {
        ".woff" => &[b"wOFF"],
        ".woff2" => &[b"wOF2"],
        ".ttf" => &[b"\x00\x01\x00\x00", b"true", b"OTTO", b"ttcf"],
        ".otf" => &[b"OTTO", b"\x00\x01\x00\x00"],
        ".ttc" => &[b"ttcf"],
        ".png" => &[b"\x89PNG"],
        ".jpg" | ".jpeg" => &[b"\xff\xd8\xff"],
        ".gif" => &[b"GIF87a", b"GIF89a"],
        ".ico" => &[b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"],
        ".bmp" => &[b"BM"],
        ".webp" => &[b"RIFF"],
        ".pdf" => &[b"%PDF"],
        ".glb" => &[b"glTF"],
        ".wasm" => &[b"\x00asm"],
        // An ID3 tag, or the first byte of an MPEG frame header. Text can't start
        // with 0xFF, so this still catches code named .mp3.
        ".mp3" => &[b"ID3", b"\xff"],
        _ => return None,
    })
}

fn is_typed(ext: &str) -> bool {
    magic(ext).is_some() || matches!(ext, ".svg" | ".mp4")
}

/// Whether the bytes are a real file of the type the extension names.
fn real_type(data: &[u8], ext: &str) -> bool {
    if ext == ".svg" {
        // SVG is XML text: after a byte order mark and whitespace it starts
        // with a tag, an XML declaration or a comment.
        let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
        let first = data.iter().find(|b| !b" \t\n\r\x0b\x0c".contains(b));
        return first == Some(&b'<');
    }
    if ext == ".mp4" {
        return is_mp4(data);
    }
    magic(ext).is_some_and(|starts| starts.iter().any(|s| data.starts_with(s)))
        && (ext != ".webp" || data.get(8..12) == Some(b"WEBP"))
}

/// Whether the bytes start with an MP4 box: a 4-byte size, then a 4-letter type.
///
/// The size can't be more than the file, or it's 0 (to the end) or 1 (a
/// 64-bit size follows). Text starts with printable bytes, which make a
/// size of 512 MiB or more, so code named .mp4 fails this.
fn is_mp4(data: &[u8]) -> bool {
    let Some((size, rest)) = data.split_first_chunk::<4>() else {
        return false;
    };
    let Some(kind) = rest.get(..4) else {
        return false;
    };
    let size = u32::from_be_bytes(*size) as usize;
    kind.iter().all(|b| (0x20..0x7f).contains(b)) && (size <= 1 || (8..=data.len()).contains(&size))
}

const LFS_POINTER: &[u8] = b"version https://git-lfs.github.com/spec/";

type Links = IndexMap<String, Vec<Finding>>;

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let memo = tree.content_memo();
    let mut links = Links::new();
    let mut out = Vec::new();
    for (path, entry) in tree.entries() {
        if !entry.is_file() || is_vendored(path) || in_git_dir(path) {
            continue;
        }
        if in_cache_dir(path) || LOCKFILES.contains(&basename(path)) {
            continue;
        }
        let known = memo.zip(tree.blob_id(path));
        if let Some((memo, key)) = known
            && let Some(found) = memo.borrow().get(key)
        {
            // Same file contents on another branch: reuse the result.
            let moved = found.iter().map(|f| Finding {
                path: path.clone(),
                ..f.clone()
            });
            hold_links(moved.collect(), &mut links, &mut out);
            continue;
        }
        let found = match tree.read(path) {
            Some(data) => one_per_line(check_file(path, &data)),
            None => Vec::new(),
        };
        if let Some((memo, key)) = known {
            memo.borrow_mut().insert(key.to_string(), found.clone());
        }
        hold_links(found, &mut links, &mut out);
    }
    out.extend(
        links
            .into_iter()
            .map(|(message, found)| merge_links(&message, found)),
    );
    out
}

/// Pass findings on, keeping shady-link ones back in `links` by message.
fn hold_links(found: Vec<Finding>, links: &mut Links, out: &mut Vec<Finding>) {
    for f in found {
        if f.rule_id == "content-shady-link" {
            links.entry(f.message.clone()).or_default().push(f);
        } else {
            out.push(f);
        }
    }
}

/// One shady-link finding per domain, naming how many other files have it.
fn merge_links(message: &str, mut found: Vec<Finding>) -> Finding {
    found.sort_by(|a, b| a.path.cmp(&b.path));
    let others = found.len() - 1;
    let mut first = found.swap_remove(0);
    match others {
        0 => {}
        1 => first.message = format!("{message}; 1 other file also links to it"),
        n => first.message = format!("{message}; {n} other files also link to it"),
    }
    first
}

/// Drop a warning on a line that already has a critical finding.
fn one_per_line(mut found: Vec<Finding>) -> Vec<Finding> {
    let is_critical = |f: &Finding| f.severity == Severity::Critical;
    let critical: HashSet<usize> = found
        .iter()
        .filter(|f| is_critical(f))
        .filter_map(|f| f.line)
        .collect();
    found.retain(|f| is_critical(f) || f.line.is_none_or(|n| !critical.contains(&n)));
    found
}

fn in_git_dir(path: &str) -> bool {
    folders(path).any(|part| part == ".git")
}

fn check_file(path: &str, data: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    let digest = hex(&Sha256::digest(data));
    if let Some(about) = known_sample(&digest) {
        let message = format!("matches a known sample: {about}");
        out.push(
            Finding::new(Severity::Critical, "ioc-file-hash", path, message)
                .snippet(&format!("sha256 {digest}")),
        );
    }

    let ext = ext(path);
    if is_typed(&ext) && !data.is_empty() && !real_type(data, &ext) {
        out.extend(fake_type(path, data, &ext));
        return out;
    }

    if data[..data.len().min(8192)].contains(&0) {
        return out; // binary
    }
    let text = decode(data);
    let kind = kind(path, &text);
    if kind == Kind::Doc {
        return out;
    }

    indicators(path, &text, &mut out);
    if data.len() > MAX_PATTERN_SIZE {
        return out;
    }
    if MINIFIED.is_match(path) || folders(path).any(|part| BUILD_DIRS.contains(&part)) {
        return out; // bundles and source maps legitimately use eval, atob and long lines
    }
    let mut found = Vec::new();
    patterns(path, &text, kind, &mut found);
    found.extend(read_exec(path, &text));
    if is_fixture_data(path) {
        soften(&mut found, None, "the file is test fixture data");
    } else if is_bundle(path, data.len(), &text) {
        soften(
            &mut found,
            Some(&BUNDLE_RULES),
            "the file is a minified bundle",
        );
    }
    out.extend(found);
    out
}

// Test fixture data: saved pages, recorded HTTP responses and parser test
// data. Test runners load these files as data and don't run them. Code files
// in test folders keep full severity, because npm test and pytest run them.
const FIXTURE_DIRS: [&str; 6] = [
    "fixtures",
    "__fixtures__",
    "testdata",
    "test-pages",
    "vcr_cassettes",
    "cassettes",
];
const FIXTURE_EXT: [&str; 6] = [".html", ".htm", ".json", ".yml", ".yaml", ".xml"];

// A large file with long lines is a minified bundle, where decode calls, eval
// and bidi characters in string data are normal. Padding a payload past this
// size only lowers these two rules. The other rules keep full severity.
const BUNDLE_SIZE: usize = 256 * 1024;
const BUNDLE_LINE: usize = 500;
const BUNDLE_RULES: [&str; 2] = ["content-decode-exec", "content-bidi"];

fn is_fixture_data(path: &str) -> bool {
    FIXTURE_EXT.contains(&ext(path).as_str())
        && folders(path).any(|part| FIXTURE_DIRS.contains(&part))
}

fn is_bundle(path: &str, size: usize, text: &str) -> bool {
    if basename(path).contains(".config.")
        || path.split('/').any(|p| matches!(p, ".vscode" | ".cursor"))
    {
        return false; // tools load these on their own
    }
    size >= BUNDLE_SIZE && text.chars().count() >= BUNDLE_LINE * (count_lines(text) + 1)
}

/// Turn critical findings of `rules` (all content rules if None) into warnings.
fn soften(found: &mut [Finding], rules: Option<&[&str]>, why: &str) {
    for f in found {
        if f.severity == Severity::Critical && rules.is_none_or(|r| r.contains(&f.rule_id)) {
            f.severity = Severity::Warning;
            f.message = format!("{}; {why}", f.message);
        }
    }
}

fn ext(path: &str) -> String {
    let name = basename(path).to_lowercase();
    name.rfind('.')
        .map_or(String::new(), |at| name[at..].to_string())
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Doc,
    Code,
    Build,
    Other,
}

fn kind(path: &str, text: &str) -> Kind {
    let ext = ext(path);
    if DOC_EXT.contains(&ext.as_str()) {
        Kind::Doc
    } else if CODE_EXT.contains(&ext.as_str()) || text.starts_with("#!") {
        Kind::Code
    } else if BUILD_FILE.is_match(path) {
        Kind::Build
    } else {
        Kind::Other
    }
}

fn count_lines(text: &str) -> usize {
    text.matches('\n').count()
}

/// Where the line holding `pos` starts and ends.
fn line_span(text: &str, pos: usize) -> (usize, usize) {
    let start = text[..pos].rfind('\n').map_or(0, |at| at + 1);
    let end = text[pos..].find('\n').map_or(text.len(), |at| at + pos);
    (start, end)
}

fn line_at(text: &str, pos: usize) -> (usize, &str) {
    let (start, end) = line_span(text, pos);
    (count_lines(&text[..pos]) + 1, &text[start..end])
}

fn finding(
    severity: Severity,
    rule: &'static str,
    path: &str,
    message: impl Into<String>,
    text: &str,
    pos: usize,
) -> Finding {
    let (number, line) = line_at(text, pos);
    Finding::new(severity, rule, path, message)
        .line(number)
        .snippet(line)
}

fn excerpt(mut finding: Finding, excerpt: &str) -> Finding {
    if !excerpt.is_empty() {
        finding.snippet = Some(make_snippet(excerpt));
    }
    finding
}

fn indicators(path: &str, text: &str, out: &mut Vec<Finding>) {
    let mut seen = HashSet::new();
    for m in INDICATOR.find_iter(text) {
        let value = m.as_str().to_lowercase();
        let Some(about) = INDICATOR_INFO.get(&value) else {
            continue;
        };
        if seen.insert(value) {
            let message = format!("names known Contagious Interview infrastructure: {about}");
            out.push(finding(
                Severity::Critical,
                "ioc-indicator",
                path,
                message,
                text,
                m.start(),
            ));
        }
    }
    if let Some(m) = STAGING.find(text) {
        let message = "URL has the numbered macOS/Linux/Windows payload path these campaigns use";
        out.push(finding(
            Severity::Critical,
            "ioc-staging-path",
            path,
            message,
            text,
            m.start(),
        ));
    }
}

fn patterns(path: &str, text: &str, kind: Kind, out: &mut Vec<Finding>) {
    out.extend(download_exec(path, text));
    out.extend(remote_eval(path, text));
    out.extend(decode_exec(path, text));
    out.extend(encoded_payload(path, text));

    let mangled: HashSet<&str> = MANGLED.find_iter(text).map(|m| m.as_str()).collect();
    if mangled.len() >= 5
        && let Some(m) = MANGLED.find(text)
    {
        let message = format!(
            "has {} obfuscator-style names such as {}",
            mangled.len(),
            m.as_str()
        );
        let rule = "content-js-obfuscation";
        let found = finding(Severity::Critical, rule, path, message, text, m.start());
        out.push(excerpt(found, m.as_str()));
    }

    out.extend(hidden_code(path, text));

    if kind != Kind::Other || path.ends_with(".json") || path.ends_with(".jsonc") {
        out.extend(bidi(path, text));
    }
    out.extend(powershell(path, text));

    let mut shell = REVERSE_SHELL.find(text);
    if shell.is_none() && PY_SOCKET.is_match(text) {
        shell = PY_SHELL.find(text);
    }
    if let Some(m) = shell {
        let message = "opens a shell for a remote machine";
        let rule = "content-reverse-shell";
        out.push(finding(
            Severity::Critical,
            rule,
            path,
            message,
            text,
            m.start(),
        ));
    }

    if let Some(m) = DEAD_DROP.find(text)
        && JS_EXEC.is_match(text)
    {
        let message = "reads blockchain transactions and also uses eval or new Function";
        let rule = "content-blockchain-dead-drop";
        out.push(finding(
            Severity::Critical,
            rule,
            path,
            message,
            text,
            m.start(),
        ));
    }

    // A link in a comment fetches nothing.
    let link = SHADY
        .find_iter(text)
        .find(|m| !is_comment(line_at(text, m.start()).1));
    if let Some(m) = link {
        let message = format!(
            "links to {}, a service malware uses to fetch payloads or send data",
            m.as_str().to_lowercase()
        );
        let rule = "content-shady-link";
        out.push(finding(
            Severity::Warning,
            rule,
            path,
            message,
            text,
            m.start(),
        ));
    }
    for m in IP_URL.captures_iter(text) {
        let Ok(address) = m[1].parse::<Ipv4Addr>() else {
            continue;
        };
        if is_global(address) && !WELL_KNOWN_IPS.contains(&&m[1]) && !INDICATOR.is_match(&m[0]) {
            let message = format!("has a URL with the public IP address {address}");
            let rule = "content-raw-ip-url";
            let start = m.get(0).map_or(0, |all| all.start());
            out.push(finding(Severity::Warning, rule, path, message, text, start));
            break;
        }
    }
}

// Public DNS resolvers and common placeholder addresses. Nobody hosts a
// payload on a public resolver, and a DNS-over-HTTPS URL fetches no code.
const WELL_KNOWN_IPS: [&str; 10] = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "1.2.3.4",
    "93.184.216.34",
];

/// `ipaddress.IPv4Address.is_global`.
fn is_global(address: Ipv4Addr) -> bool {
    match address.octets() {
        [192, 0, 0, 9 | 10] => true,
        [0 | 10 | 127 | 240..=255, ..] | [169, 254, ..] | [172, 16..=31, ..] => false,
        [192, 0, 0 | 2, _] | [192, 168, ..] | [198, 18 | 19, ..] => false,
        [198, 51, 100, _] | [203, 0, 113, _] | [100, 64..=127, ..] => false,
        _ => true,
    }
}

fn is_comment(line: &str) -> bool {
    let line = lstrip(line);
    ["//", "#", "*", "/*", "<!--", "--"]
        .iter()
        .any(|start| line.starts_with(start))
}

fn download_exec(path: &str, text: &str) -> Option<Finding> {
    // HTML can't pipe anything into a shell; a page that shows an install
    // command is documentation. Workflows under .github/ and actions run on
    // CI runners, not on the machine of someone who clones, installs or opens
    // the project, so an attacker gains nothing there against that person.
    if matches!(ext(path).as_str(), ".html" | ".htm")
        || matches!(basename(path), "action.yml" | "action.yaml")
        || folders(path).any(|part| part == ".github")
    {
        return None;
    }
    const MESSAGE: &str =
        "pipes a download into a shell or interpreter, which runs whatever the server sends";
    let rule = "content-download-exec";
    let mut warning = None;
    for m in DOWNLOAD_EXEC.find_iter(text) {
        let (_, line) = line_at(text, m.start());
        if is_comment(line) {
            continue; // a usage note at the top of an install script
        }
        if let Some(why) = risky_url(line, true) {
            let message = format!("{MESSAGE}; the URL is {why}");
            return Some(finding(
                Severity::Critical,
                rule,
                path,
                message,
                text,
                m.start(),
            ));
        }
        warning.get_or_insert(m.start());
    }
    warning.map(|pos| finding(Severity::Warning, rule, path, MESSAGE, text, pos))
}

regex!(URL, r#"\b(https?)://([^\s/'"`:)]+)"#, "i");
const LOCAL_HOSTS: [&str; 4] = ["localhost", "127.0.0.1", "0.0.0.0", "[::1]"];

/// Why a URL on this line is worth more than a warning, or None.
///
/// With `plain_http` false, plain HTTP to a remote host doesn't count.
fn risky_url(line: &str, plain_http: bool) -> Option<&'static str> {
    if INDICATOR.is_match(line) {
        return Some("a known indicator");
    }
    if STAGING.is_match(line) {
        return Some("a campaign staging path");
    }
    if SHADY.is_match(line) {
        return Some("a shady service");
    }
    for m in URL.captures_iter(line) {
        let address = m[2].parse::<Ipv4Addr>().ok();
        if address.is_some_and(is_global) {
            return Some("a raw public IP address");
        }
        let local = address.is_some() || LOCAL_HOSTS.contains(&m[2].to_lowercase().as_str());
        if plain_http && m[1].eq_ignore_ascii_case("http") && !local {
            return Some("plain HTTP");
        }
    }
    None
}

// How far apart, in lines, a decode call and an exec call may be.
const NEAR: usize = 5; // critical: the decoded text is run right away
const FAR: usize = 20; // warning: further apart, the two are usually unrelated
regex_match!(LITERAL_ARG, r#"\s*b?['"]([A-Za-z0-9+/]{8,}={0,2})['"]"#);
regex!(
    FETCH_CALL,
    r"\b(axios(\.\w+)?|fetch|https?\.get|request)\s*\("
);

fn hidden_code(path: &str, text: &str) -> Option<Finding> {
    let gap = " ".repeat(50);
    let mut warning = None;
    for m in HIDDEN.find_iter(text) {
        let (start, end) = line_span(text, m.start());
        let line = lstrip(&text[start..end]);
        let hidden = line.find(&gap).map_or(line, |at| strip(&line[at..]));
        if suspicious(hidden) || JS_EXEC.is_match(hidden) || PY_EXEC.is_match(hidden) {
            let severity = Severity::Critical;
            return Some(hidden_finding(
                severity,
                path,
                text,
                m.start(),
                m.as_str(),
                hidden,
            ));
        }
        if warning.is_none() && looks_like_code(hidden) && !block_indent(text, start, m.as_str()) {
            warning = Some((m.start(), m.as_str(), hidden));
        }
    }
    let (pos, matched, hidden) = warning?;
    Some(hidden_finding(
        Severity::Warning,
        path,
        text,
        pos,
        matched,
        hidden,
    ))
}

fn hidden_finding(
    severity: Severity,
    path: &str,
    text: &str,
    pos: usize,
    matched: &str,
    hidden: &str,
) -> Finding {
    let number = count_lines(&text[..pos]) + 1;
    let message = format!(
        "line {number} has code after {} characters of whitespace, past the edge of most editors",
        matched.chars().count()
    );
    Finding::new(severity, "content-hidden-code", path, message)
        .line(number)
        .snippet(hidden)
}

/// Whether text after a long gap could do something: not a comment, table or word.
fn looks_like_code(hidden: &str) -> bool {
    // An aligned trailing comment.
    let comment = ["//", "#", "/*", "<!--"]
        .iter()
        .any(|start| hidden.starts_with(start));
    !comment && (CODE_WORDS.is_match(hidden) || hidden.contains(['(', '=']))
}

/// Whether a deeply indented line sits in a block indented about as deep.
fn block_indent(text: &str, start: usize, matched: &str) -> bool {
    if !matched.starts_with(is_space) {
        return false; // a gap inside the line, not an indent
    }
    for prev in text[..start].strip_suffix('\n').unwrap_or("").rsplit('\n') {
        if !strip(prev).is_empty() {
            let indent = prev.chars().take_while(|c| is_space(*c)).count();
            return indent.abs_diff(matched.chars().count()) <= 40;
        }
    }
    false
}

fn remote_eval(path: &str, text: &str) -> Option<Finding> {
    let rule = "content-remote-eval";
    let mut warning = None;
    for m in REMOTE_EVAL.captures_iter(text) {
        let start = m.get(0)?.start();
        if m.name("attr").is_some_and(|attr| attr.as_str() == "body") {
            let owner = m
                .name("obj")
                .and_then(|obj| obj.as_str().rsplit('.').next());
            match owner {
                // The page's own DOM, not a response.
                Some("document") => continue,
                // Code sent in a request, as a dev server or a web shell runs it.
                Some("req" | "request") => {
                    warning.get_or_insert(start);
                    continue;
                }
                _ => {}
            }
        }
        let message = "runs code it fetched over the network";
        return Some(finding(
            Severity::Critical,
            rule,
            path,
            message,
            text,
            start,
        ));
    }
    let message = "runs code sent in an HTTP request, if someone starts this server";
    warning.map(|pos| finding(Severity::Warning, rule, path, message, text, pos))
}

/// Critical when a line leaves a bidi control open, a warning when all close.
fn bidi(path: &str, text: &str) -> Option<Finding> {
    let code = |found: &str| found.chars().next().map_or(0, u32::from);
    let has = |found: &str| {
        format!(
            "has the bidirectional control character U+{:04X}",
            code(found)
        )
    };
    let rule = "content-bidi";
    let mut first = None;
    let mut pos = 0;
    while pos <= text.len()
        && let Some(m) = BIDI.find_at(text, pos)
    {
        let (start, end) = line_span(text, m.start());
        if !bidi_closed(BIDI.find_iter(&text[start..end]).map(|c| code(c.as_str()))) {
            let message = format!(
                "{}, which makes code display differently from how it runs",
                has(m.as_str())
            );
            return Some(finding(
                Severity::Critical,
                rule,
                path,
                message,
                text,
                m.start(),
            ));
        }
        first.get_or_insert((m.start(), m.as_str()));
        pos = end + 1;
    }
    let (pos, found) = first?;
    let message = format!(
        "{}; every one on the line is closed on the same line, as in test strings",
        has(found)
    );
    Some(finding(Severity::Warning, rule, path, message, text, pos))
}

/// Whether every embedding, override and isolate in one line is closed in it.
///
/// PDF closes an embedding or override, and PDI closes an isolate and anything
/// opened inside it. Trojan Source lines leave one open to the end of the line.
fn bidi_closed(chars: impl Iterator<Item = u32>) -> bool {
    let mut stack = Vec::new();
    for c in chars {
        match c {
            0x202a | 0x202b | 0x202d | 0x202e => stack.push('e'), // LRE, RLE, LRO, RLO
            0x2066..=0x2068 => stack.push('i'),                   // LRI, RLI, FSI
            // PDF
            0x202c => {
                if stack.pop() != Some('e') {
                    return false;
                }
            }
            // PDI
            _ => match stack.iter().rposition(|s| *s == 'i') {
                Some(at) => stack.truncate(at),
                None => return false,
            },
        }
    }
    stack.is_empty()
}

// The installer command from chocolatey.org. Someone who controls that site
// could serve a payload, so it stays a warning rather than a skip.
regex_full!(
    CHOCOLATEY,
    r"https://(community\.)?chocolatey\.org/install\.ps1",
    "i"
);
regex!(ANY_URL, r#"https?://[^\s'"()]+"#, "i");

fn powershell(path: &str, text: &str) -> Option<Finding> {
    let rule = "content-powershell-cradle";
    let mut warning = None;
    for m in POWERSHELL.captures_iter(text) {
        let start = m.get(0)?.start();
        let (_, line) = line_at(text, start);
        let mut urls = ANY_URL.find_iter(line).peekable();
        let encoded = m.get(1).is_some();
        if !encoded && urls.peek().is_some() && urls.all(|u| CHOCOLATEY.is_match(u.as_str())) {
            warning.get_or_insert(start);
            continue;
        }
        let message = "runs an encoded or downloaded PowerShell command";
        return Some(finding(
            Severity::Critical,
            rule,
            path,
            message,
            text,
            start,
        ));
    }
    let message = "downloads and runs the official Chocolatey installer";
    warning.map(|pos| finding(Severity::Warning, rule, path, message, text, pos))
}

fn decode_exec(path: &str, text: &str) -> Option<Finding> {
    let starts: Vec<usize> = std::iter::once(0)
        .chain(text.match_indices('\n').map(|(at, _)| at + 1))
        .collect();
    let fetches = FETCH_CALL.is_match(text);
    let one = |decode: &Re, exec: &Re| decode_exec_one(path, text, &starts, fetches, decode, exec);
    match (one(&PY_DECODE, &PY_EXEC), one(&JS_DECODE, &JS_EXEC)) {
        (Some(py), Some(js)) if js.severity > py.severity => Some(js),
        (py, js) => py.or(js),
    }
}

/// The finding for the decode call nearest to an exec call, if any is near.
fn decode_exec_one(
    path: &str,
    text: &str,
    starts: &[usize],
    fetches: bool,
    decode: &Re,
    execute: &Re,
) -> Option<Finding> {
    let line_of = |pos: usize| starts.partition_point(|s| *s <= pos);
    let execs: Vec<usize> = execute
        .find_iter(text)
        .map(|m| line_of(m.start()))
        .collect();
    if execs.is_empty() {
        return None;
    }
    let rule = "content-decode-exec";
    let mut warning = None;
    for d in decode.find_iter(text) {
        let number = line_of(d.start());
        let end = starts.get(number).map_or(text.len(), |next| next - 1);
        let line = &text[starts[number - 1]..end];
        let i = execs.partition_point(|e| *e < number);
        let near = &execs[i.saturating_sub(1)..(i + 1).min(execs.len())];
        let gap = near.iter().map(|e| e.abs_diff(number)).min()?;
        let away = format!("{gap} line{} away", if gap > 1 { "s" } else { "" });
        let message = if gap == 0 {
            "decodes base64 and runs it".to_string()
        } else if gap <= NEAR {
            format!("decodes base64 and runs it {away}")
        } else if fetches && decodes_to_url(text, d.start()) {
            "decodes a hidden URL, fetches it and calls eval or exec".to_string()
        } else {
            if gap <= FAR && warning.is_none() {
                let message = format!("decodes base64 and calls eval or exec {away}");
                let found = Finding::new(Severity::Warning, rule, path, message);
                warning = Some(found.line(number).snippet(line));
            }
            continue;
        };
        let found = Finding::new(Severity::Critical, rule, path, message);
        return Some(found.line(number).snippet(line));
    }
    warning
}

/// `base64.b64decode(blob + padding, validate=True)`, or None if it raises.
fn b64decode(blob: &str) -> Option<Vec<u8>> {
    const PYTHON: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    let padding = "=".repeat(blob.len().wrapping_neg() % 4);
    PYTHON.decode(format!("{blob}{padding}")).ok()
}

/// Whether this decode call's argument is a base64 literal of a URL.
fn decodes_to_url(text: &str, decode_at: usize) -> bool {
    let from = text[decode_at..]
        .find('(')
        .map_or(0, |at| decode_at + at + 1);
    let Some(m) = LITERAL_ARG.captures(&text[from..]) else {
        return false;
    };
    b64decode(&m[1])
        .is_some_and(|plain| plain.starts_with(b"http://") || plain.starts_with(b"https://"))
}

fn encoded_payload(path: &str, text: &str) -> Option<Finding> {
    for m in BASE64_BLOB.find_iter(text).take(20) {
        let before = &text[..m.start()];
        let near = before
            .char_indices()
            .rev()
            .nth(39)
            .map_or(before, |(at, _)| &before[at..]);
        if near.contains("base64,") {
            continue; // a data: URI, usually an image or a source map
        }
        if token_before(before).contains("://") {
            // Part of a URL, such as a playground link. Code that decodes and
            // runs it still needs a decode call, which content-decode-exec checks.
            continue;
        }
        let blob = m.as_str();
        let Some(plain) = b64decode(blob).and_then(|d| String::from_utf8(d).ok()) else {
            continue;
        };
        if !mostly_printable(&plain) || !is_code(&plain) {
            continue;
        }
        let message = format!(
            "has a {}-character base64 string that decodes to code",
            blob.len()
        );
        let rule = "content-encoded-payload";
        let found = finding(Severity::Critical, rule, path, message, text, m.start());
        return Some(excerpt(found, &plain));
    }
    None
}

fn mostly_printable(plain: &str) -> bool {
    let printable = plain
        .chars()
        .filter(|c| is_printable(*c) || "\n\r\t".contains(*c))
        .count();
    printable as f64 >= 0.95 * plain.chars().count() as f64
}

/// The run of characters at the end of `before` that could belong to one URL.
fn token_before(before: &str) -> &str {
    let token = before
        .char_indices()
        .rev()
        .take(2000)
        .take_while(|(_, c)| !URL_STOPS.contains(*c));
    token.last().map_or("", |(at, _)| &before[at..])
}

/// Whether decoded base64 text looks like code rather than data.
fn is_code(plain: &str) -> bool {
    let start = plain.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    let start = head(start, 20).to_lowercase();
    if ["<!doctype", "<html", "<?xml"]
        .iter()
        .any(|s| start.starts_with(s))
    {
        // A saved page or an XML reply, as in recorded HTTP responses. A page
        // only runs in a browser, and code that decodes it to run it still
        // needs a decode call, which content-decode-exec checks.
        return false;
    }
    let words: Vec<&str> = CODE_WORDS.find_iter(plain).map(|m| m.as_str()).collect();
    if words.is_empty() {
        return false;
    }
    if words.iter().all(|w| w.starts_with("http")) {
        // JSON, XML and JWTs carry URLs all the time, and old pages still
        // link over plain HTTP. A URL alone counts only when it is a known
        // indicator, a staging path, a shady service or a raw public IP.
        return risky_url(plain, false).is_some();
    }
    true
}

// Image formats that browsers and image libraries open whatever the extension.
const IMAGE_EXT: [&str; 7] = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp"];

/// Whether the bytes start like a PNG, JPEG, GIF, ICO, BMP or WebP image.
fn is_image(data: &[u8]) -> bool {
    let starts = [".png", ".jpg", ".gif", ".ico"]
        .into_iter()
        .filter_map(magic)
        .flatten();
    if starts.into_iter().any(|start| data.starts_with(start)) {
        return true;
    }
    if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
        return true;
    }
    // "BM" alone could start a line of code, so also need the four reserved
    // header bytes, which are zero in real BMP files and can't be in source text.
    data.starts_with(b"BM") && data.get(6..10) == Some(&[0; 4])
}

fn fake_type(path: &str, data: &[u8], ext: &str) -> Option<Finding> {
    if data.starts_with(LFS_POINTER) {
        return None; // a Git LFS pointer, fetched later by git lfs
    }
    if IMAGE_EXT.contains(&ext) && is_image(data) {
        // A JPEG named .png or a PNG named .ico is a real image either way.
        // Fonts stay strict: a font loader doesn't accept another format.
        return None;
    }
    if data.len() < 64 && !text_has_code(&decode(data)) {
        return None; // a placeholder such as "x" or "png", too small to hold a payload
    }
    let head = &data[..data.len().min(4096)];
    let looks_text = !head.contains(&0);
    let text = if looks_text {
        decode(head)
    } else {
        String::new()
    };
    let why = if looks_text && text_has_code(&text) {
        "; it's text that looks like code".to_string()
    } else if let Some(encoding) = encoded_code(&text) {
        format!("; it's {encoding} text that decodes to code")
    } else {
        String::new()
    };
    let severity = if why.is_empty() {
        Severity::Warning
    } else {
        Severity::Critical
    };
    let message = format!(
        "is named {ext} but its bytes aren't a {} file{why}",
        &ext[1..]
    );
    let found = Finding::new(severity, "fake-file-type", path, message);
    let found = found.line(looks_text.then_some(1));
    Some(if strip(&text).is_empty() {
        found
    } else {
        found.snippet(splitlines(&text)[0])
    })
}

fn text_has_code(text: &str) -> bool {
    CODE_WORDS.is_match(text) || MANGLED.is_match(text) || suspicious(text)
}

regex_full!(HEX_TEXT, r"[0-9a-fA-F\s]+");
regex_full!(BASE64_TEXT, r"[A-Za-z0-9+/_\-\s]+={0,2}\s*");

/// "hex" or "base64" if the text is only that encoding and decodes to code.
fn encoded_code(text: &str) -> Option<&'static str> {
    let compact: String = text.chars().filter(|c| !is_space(*c)).collect();
    if compact.chars().count() < 32 {
        return None;
    }
    let (encoding, decoded) = if HEX_TEXT.is_match(text) {
        let digit = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
        let pairs = compact.as_bytes().as_chunks::<2>().0;
        (
            "hex",
            pairs
                .iter()
                .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
                .collect(),
        )
    } else if BASE64_TEXT.is_match(text) {
        let body = compact
            .trim_end_matches('=')
            .replace('-', "+")
            .replace('_', "/");
        ("base64", b64decode(&body[..body.len() / 4 * 4])?)
    } else {
        return None;
    };
    let plain = decode(&decoded);
    (mostly_printable(&plain) && text_has_code(&plain)).then_some(encoding)
}

regex!(READ_FILE, r"\breadFile(Sync)?\s*\(");
// The global eval, not a method such as page.eval in a browser test.
regex!(
    RUN_CODE,
    r"(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*runIn\w*\s*\("
);
const JS_EXT: [&str; 9] = [
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", "",
];
// A path that names a font, image, 3D model or media file. Nothing honest
// reads one of these to run it as code.
regex!(
    ASSET_PATH,
    concat!(
        r"[\w./-]+\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|bmp|webp|svg|glb|gltf|obj|fbx|",
        r#"mp3|mp4|wav|ogg|webm)(?=['"`])"#
    ),
    "i"
);

/// A JavaScript file that reads a file and runs code with eval, new Function or vm.
///
/// Critical when a read names an asset. Otherwise a warning, and only when
/// the code runs within 10 lines after a read, as in a loader. Test runners
/// and build scripts that read a file and eval something far away stay quiet.
/// Files with no extension count too, since `node file` runs them.
fn read_exec(path: &str, text: &str) -> Option<Finding> {
    if !JS_EXT.contains(&ext(path).as_str()) {
        return None;
    }
    let runs: Vec<_> = RUN_CODE.find_iter(text).collect();
    if runs.is_empty() {
        return None;
    }
    let reads: Vec<_> = READ_FILE.find_iter(text).collect();
    let asset = reads
        .iter()
        .find_map(|m| ASSET_PATH.find(call_args(&text[m.end()..])));
    let what = |run: &str| strip(run.trim_end_matches('(')).to_string();
    let (severity, run, message) = if let Some(asset) = asset {
        let message = format!(
            "reads {}, a file named like an asset, and runs code with {}",
            asset.as_str(),
            what(runs[0].as_str())
        );
        (Severity::Critical, &runs[0], message)
    } else {
        let read_lines: Vec<usize> = reads
            .iter()
            .map(|m| count_lines(&text[..m.start()]))
            .collect();
        let run = runs.iter().find(|r| {
            let line = count_lines(&text[..r.start()]);
            read_lines.iter().any(|n| (*n..=n + 10).contains(&line))
        })?;
        let what = what(run.as_str());
        let message = format!("reads a file and runs code with {what} a few lines later");
        (Severity::Warning, run, message)
    };
    Some(finding(
        severity,
        "content-read-exec",
        path,
        message,
        text,
        run.start(),
    ))
}

/// The text of a call's arguments: from the start of `text`, just after the
/// call's "(", to the matching ")".
fn call_args(text: &str) -> &str {
    let mut depth = 1;
    for (i, c) in text.char_indices().take(500) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return &text[..i];
                }
            }
            _ => {}
        }
    }
    head(text, 500)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_addresses() {
        for (address, global) in [
            ("8.8.8.8", true),
            ("192.0.0.9", true),
            ("192.0.0.8", false),
            ("100.64.0.1", false),
            ("100.128.0.1", true),
            ("172.32.0.1", true),
            ("224.0.0.1", true),
            ("255.255.255.255", false),
        ] {
            assert_eq!(is_global(address.parse().unwrap()), global, "{address}");
        }
    }

    #[test]
    fn base64_like_python() {
        assert_eq!(b64decode("aGk"), Some(b"hi".to_vec()));
        assert_eq!(b64decode("aGl"), Some(b"hi".to_vec())); // nonzero trailing bits
        assert_eq!(b64decode("aGk="), Some(b"hi".to_vec()));
        assert_eq!(b64decode("aGkhIA="), Some(b"hi! ".to_vec()));
        assert_eq!(b64decode("aGkhI"), None);
        assert_eq!(b64decode("aGkh="), None);
    }

    #[test]
    fn mp4_boxes() {
        assert!(is_mp4(b"\0\0\0\x08ftyp"));
        assert!(!is_mp4(b"\0\0\0\x09ftyp"));
        assert!(!is_mp4(b"const a = 1"));
        assert!(!is_mp4(b"\0\0"));
    }
}
