//! npm dependencies that the GitHub Advisory Database lists as malware.
//!
//! The list is `src/dontrun/data/malicious_npm.tsv`, compiled into the binary.
//! See `src/dontrun/checks/npm_packages.py` for which names and versions count.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use serde_json::{Map, Value};

use super::common::{basename, find_line, in_cache_dir, is_vendored, parent};
use super::reach::Reach;
use crate::finding::{Finding, Severity};
use crate::pyjson::{self, as_dict, as_str};
use crate::pystr::{is_space, lstrip, partition, rstrip, splitlines, strip, strip_quotes};
use crate::re::{regex, regex_full, regex_match};
use crate::tree::{FileTree, read_text};

const DEP_FIELDS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];
const PUBLIC_REGISTRIES: [&str; 3] = [
    "registry.npmjs.org",
    "registry.npmjs.com",
    "registry.yarnpkg.com",
];

// Specs and resolutions that point into the project or the disk, not a registry.
regex_match!(LOCAL_PROTOCOL, r"^(file|link|workspace|portal):");
regex!(LOCAL_DESCRIPTOR, r"@(file|link|workspace|portal):");

regex_full!(
    VERSION,
    r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?"
);
regex_full!(COMPARATOR, r"(<=|>=|<|>|=)?\s*(\S+)");
regex_full!(
    RC_SCOPE,
    r#"\s*["']?@([^:\s"']+):registry["']?\s*(?:=|\s)\s*(\S.*?)\s*"#
);
regex_full!(
    YARN_FIELD,
    r#"\s+(version|resolved|resolution):?\s+"?([^"\s]+)"?\s*"#
);
regex_full!(PNPM_KEY, r#"\s{2}['"]?(/?[^'"\s:]+)['"]?:\s*"#);
regex!(PNPM_TARBALL, r#"\btarball:\s*['"]?([^'",}\s]+)"#);

/// What the bundled list says about one package name.
struct Advisory {
    /// None means every version.
    ranges: Option<Vec<&'static str>>,
    ids: Vec<String>,
}

impl Advisory {
    /// Whether `version` is malicious. An unknown version counts only if all are.
    fn covers(&self, version: Option<&str>) -> bool {
        let Some(ranges) = &self.ranges else {
            return true;
        };
        let key = version.and_then(version_key);
        key.is_some_and(|key| ranges.iter().any(|r| in_range(&key, r)))
    }
}

const LIST: &str = include_str!("../../../src/dontrun/data/malicious_npm.tsv");

#[cfg(feature = "test-hooks")]
fn list() -> &'static str {
    match std::env::var("DONTRUN_TEST_ADVISORIES") {
        Ok(path) => Box::leak(
            std::fs::read_to_string(path)
                .expect("test list")
                .into_boxed_str(),
        ),
        Err(_) => LIST,
    }
}

#[cfg(not(feature = "test-hooks"))]
fn list() -> &'static str {
    LIST
}

/// The bundled list: one tab-separated line per package, `#` for comments.
static ADVISORIES: LazyLock<HashMap<&'static str, Advisory>> = LazyLock::new(|| {
    let mut out = HashMap::new();
    for line in list().lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split('\t');
        let mut next = || fields.next().expect("four fields");
        let (name, ids, _published, versions) = (next(), next(), next(), next());
        let ranges = (versions != "*").then(|| versions.split('|').collect());
        let ids = ids.split(',').map(|i| format!("GHSA-{i}")).collect();
        out.insert(name, Advisory { ranges, ids });
    }
    out
});

/// A number of any size: compare the length first, then the digits.
type Number = (usize, String);

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Pre {
    Number(Number),
    Text(String),
    /// A release sorts after every prerelease of the same version.
    Release,
}

/// Orders versions the way semver does.
type VersionKey = (Number, Number, Number, Vec<Pre>);

fn number(digits: &str) -> Number {
    let digits = digits.trim_start_matches('0');
    (digits.len(), digits.to_string())
}

fn version_key(version: &str) -> Option<VersionKey> {
    let m = VERSION.captures(strip(version))?;
    let pre = match m.get(4) {
        None => vec![Pre::Release],
        Some(pre) => {
            let part = |p: &str| match p {
                "" => Pre::Text(String::new()),
                p if p.bytes().all(|b| b.is_ascii_digit()) => Pre::Number(number(p)),
                p => Pre::Text(p.to_string()),
            };
            pre.as_str().split('.').map(part).collect()
        }
    };
    Some((number(&m[1]), number(&m[2]), number(&m[3]), pre))
}

/// Whether a version is in an advisory range such as `>= 1.0.0, < 1.0.5`.
///
/// A range dontrun can't read matches nothing, so a bad entry can't cause
/// false alarms.
fn in_range(key: &VersionKey, spec: &str) -> bool {
    let mut parts = spec
        .split(',')
        .map(strip)
        .filter(|p| !p.is_empty())
        .peekable();
    parts.peek().is_some()
        && parts.all(|part| {
            let Some(m) = COMPARATOR.captures(part) else {
                return false;
            };
            let Some(bound) = version_key(&m[2]) else {
                return false;
            };
            match m.get(1).map_or("=", |op| op.as_str()) {
                "<" => *key < bound,
                "<=" => *key <= bound,
                ">" => *key > bound,
                ">=" => *key >= bound,
                _ => *key == bound,
            }
        })
}

/// A dependency as one file names it.
struct Dep {
    name: String,
    version: Option<String>,
    line: Option<usize>,
    /// Where a lockfile says it was downloaded from.
    resolved: Option<String>,
}

type Private = IndexMap<String, HashSet<String>>;

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let reach = Reach::new(tree);
    let mut manifests = Vec::new();
    // Folder prefix -> scopes and scoped names that come from another registry.
    let mut private = Private::new();
    for path in tree.entries().keys() {
        if is_vendored(path) || in_cache_dir(path) {
            continue;
        }
        let name = basename(path);
        if matches!(name, ".npmrc" | ".yarnrc" | ".yarnrc.yml") {
            if let Some(text) = read_text(tree, path) {
                let scopes = if name == ".yarnrc.yml" {
                    yarnrc_yml_scopes(&text)
                } else {
                    rc_scopes(&text)
                };
                let known = private.entry(parent(path).to_string()).or_default();
                known.extend(scopes.into_iter().map(|s| format!("@{s}/")));
            }
            continue;
        }
        let parse: fn(&str) -> Vec<Dep> = match name {
            "package.json" => package_json,
            "package-lock.json" | "npm-shrinkwrap.json" => npm_lock,
            "yarn.lock" => yarn_lock,
            "pnpm-lock.yaml" => pnpm_lock,
            _ => continue,
        };
        let Some(text) = read_text(tree, path) else {
            continue;
        };
        let deps = parse(&text);
        let known = private.entry(parent(path).to_string()).or_default();
        let is_private = |d: &&Dep| d.name.starts_with('@') && private_host(d.resolved.as_deref());
        known.extend(deps.iter().filter(is_private).map(|d| d.name.clone()));
        manifests.push((path, text, deps));
    }
    let mut out = Vec::new();
    for (path, text, deps) in manifests {
        let reached = reach.npm_reaches(path);
        let skip = inherited(&private, path);
        let mut seen = HashSet::new();
        for dep in &deps {
            let Some(advisory) = ADVISORIES.get(dep.name.as_str()) else {
                continue;
            };
            let key = (&dep.name, &dep.version);
            if seen.contains(&key)
                || !advisory.covers(dep.version.as_deref())
                || from_private_registry(&dep.name, &skip)
            {
                continue;
            }
            seen.insert(key);
            out.push(finding(path, &text, dep, advisory, reached));
        }
    }
    out
}

/// What config and lockfiles in the folder of `path` and its parents mark as private.
fn inherited<'p>(private: &'p Private, path: &str) -> HashSet<&'p str> {
    let folder = parent(path);
    let above = private
        .iter()
        .filter(|(prefix, _)| folder.starts_with(prefix.as_str()));
    above
        .flat_map(|(_, names)| names.iter().map(String::as_str))
        .collect()
}

/// Whether a scoped package comes from a registry other than the public one.
fn from_private_registry(name: &str, private: &HashSet<&str>) -> bool {
    match name.split_once('/') {
        Some((scope, _)) if name.starts_with('@') => {
            private.contains(name) || private.contains(format!("{scope}/").as_str())
        }
        _ => false,
    }
}

/// Whether `url` names a host other than the public npm registry.
fn private_host(url: Option<&str>) -> bool {
    let Some(url) = url else { return false };
    host_of(strip_quotes(strip(url)))
        .is_some_and(|host| !PUBLIC_REGISTRIES.contains(&host.as_str()))
}

/// `urlsplit(url).hostname`, or None when it has none or doesn't parse.
fn host_of(url: &str) -> Option<String> {
    let url = url
        .trim_start_matches(|c: char| c <= ' ')
        .replace(['\t', '\r', '\n'], "");
    let is_scheme = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    };
    let rest = url
        .split_once(':')
        .filter(|(s, _)| is_scheme(s))
        .map_or(url.as_str(), |(_, r)| r);
    let netloc = rest.strip_prefix("//")?.split(['/', '?', '#']).next()?;
    if netloc.contains('[') != netloc.contains(']') {
        return None;
    }
    let host = netloc.rsplit('@').next()?;
    let host = match host.split_once('[') {
        Some((_, bracketed)) => bracketed.split(']').next()?,
        None => host.split(':').next()?,
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Scopes that a `.npmrc` (`@s:registry=url`) or a `.yarnrc` (`"@s:registry" url`)
/// maps to another registry.
fn rc_scopes(text: &str) -> Vec<String> {
    let matches = splitlines(text)
        .into_iter()
        .filter_map(|line| RC_SCOPE.captures(line));
    matches
        .filter(|m| private_host(Some(&m[2])))
        .map(|m| m[1].to_lowercase())
        .collect()
}

fn indent_of(line: &str) -> usize {
    line.chars().take_while(|c| is_space(*c)).count()
}

/// Scopes whose `npmScopes.<scope>.npmRegistryServer` in `.yarnrc.yml` is another host.
fn yarnrc_yml_scopes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_scopes = false;
    let mut scope_indent = None;
    let mut scope = String::new();
    for line in splitlines(text) {
        if strip(line).is_empty() || lstrip(line).starts_with('#') {
            continue;
        }
        let indent = indent_of(line);
        if indent == 0 {
            in_scopes = strip_quotes(strip(partition(line, ":").0)) == "npmScopes";
            scope_indent = None;
            continue;
        }
        if !in_scopes {
            continue;
        }
        let (key, value) = partition(strip(line), ":");
        let key = strip_quotes(key);
        if scope_indent.is_none_or(|at| indent <= at) {
            scope_indent = Some(indent);
            scope = key.strip_prefix('@').unwrap_or(key).to_lowercase();
        } else if key == "npmRegistryServer" && private_host(Some(strip(value))) {
            out.push(scope.clone());
        }
    }
    out
}

fn finding(path: &str, text: &str, dep: &Dep, advisory: &Advisory, reached: bool) -> Finding {
    let which = match &advisory.ranges {
        None => format!("every version of {}", dep.name),
        Some(_) => format!("{}@{}", dep.name, dep.version.as_deref().unwrap_or("None")),
    };
    let ids = advisory.ids[..advisory.ids.len().min(3)].join(", ");
    let mut message = format!(
        "GitHub advisory {ids} lists {which} as npm malware. Installing or importing it runs the \
         attacker's code."
    );
    if !reached {
        message.push_str(&format!(
            " It runs when someone installs inside {}, which an install at the project root \
             doesn't reach.",
            parent(path)
        ));
    }
    let severity = if reached {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let finding = Finding::new(severity, "known-malicious-package", path, message).line(dep.line);
    match dep
        .line
        .map(|n| splitlines(text)[n - 1])
        .filter(|s| !s.is_empty())
    {
        Some(snippet) => finding.snippet(snippet),
        None => finding,
    }
}

/// Follow an npm alias such as `"x": "npm:evil@1.0.0"` to the package it installs.
fn real_name<'a>(name: &'a str, spec: &'a str) -> (&'a str, &'a str) {
    match spec.strip_prefix("npm:") {
        Some(target) => split_at_version(target).unwrap_or((target, "")),
        None => (name, spec),
    }
}

/// Split at the first `@` after the first character, which can start a scope.
fn split_at_version(text: &str) -> Option<(&str, &str)> {
    let first = text.chars().next()?.len_utf8();
    let at = text[first..].find('@')? + first;
    Some((&text[..at], &text[at + 1..]))
}

/// Whether a lockfile's `resolved` points at a path rather than a download.
fn local_resolved(resolved: Option<&str>) -> bool {
    let value = strip_quotes(strip(resolved.unwrap_or("")));
    LOCAL_PROTOCOL.is_match(value) || ["./", "../", "/"].iter().any(|p| value.starts_with(p))
}

fn exact(spec: &str) -> Option<String> {
    let spec = strip(spec);
    let spec = strip(spec.strip_prefix('=').unwrap_or(spec));
    VERSION.is_match(spec).then(|| spec.to_string())
}

fn package_json(text: &str) -> Vec<Dep> {
    let doc = pyjson::parse(text);
    let pkg = as_dict(doc.as_ref());
    let mut out = Vec::new();
    if pkg.contains_key("unity") {
        return out; // a Unity package manifest: Unity's registry, never npm
    }
    for field in DEP_FIELDS {
        for (dep, spec) in as_dict(pkg.get(field)) {
            let Some(spec) = spec.as_str().filter(|s| !LOCAL_PROTOCOL.is_match(strip(s))) else {
                continue;
            };
            let (name, spec) = real_name(dep, spec);
            out.push(Dep {
                name: name.to_string(),
                version: exact(spec),
                line: find_line(text, &format!("\"{dep}\"")),
                resolved: None,
            });
        }
    }
    out
}

fn npm_lock(text: &str) -> Vec<Dep> {
    let doc = pyjson::parse(text);
    let lock = as_dict(doc.as_ref());
    let mut out = Vec::new();
    // lockfileVersion 2 and 3: a flat map of install paths.
    for (key, value) in as_dict(lock.get("packages")) {
        let entry = as_dict(Some(value));
        let Some((_, installed)) = key.rsplit_once("node_modules/") else {
            continue;
        };
        let resolved = as_str(entry.get("resolved"));
        let version = as_str(entry.get("version"));
        if entry.get("link") == Some(&Value::Bool(true))
            || local_resolved(resolved)
            || LOCAL_PROTOCOL.is_match(version.unwrap_or(""))
        {
            continue;
        }
        let name = as_str(entry.get("name"))
            .filter(|n| !n.is_empty())
            .unwrap_or(installed);
        out.push(Dep {
            name: name.to_string(),
            version: version.map(str::to_string),
            line: find_line(text, &format!("\"{key}\"")),
            resolved: resolved.map(str::to_string),
        });
    }
    // lockfileVersion 1: nested dependencies.
    npm_lock_v1(text, as_dict(lock.get("dependencies")), 0, &mut out);
    out
}

fn npm_lock_v1(text: &str, deps: &Map<String, Value>, depth: usize, out: &mut Vec<Dep>) {
    if depth > 50 {
        return;
    }
    for (name, value) in deps {
        let entry = as_dict(Some(value));
        let version = as_str(entry.get("version")).unwrap_or("");
        let resolved = as_str(entry.get("resolved"));
        if !LOCAL_PROTOCOL.is_match(version) && !local_resolved(resolved) {
            let (real, version) = real_name(name, version);
            out.push(Dep {
                name: real.to_string(),
                version: Some(version.to_string()).filter(|v| !v.is_empty()),
                line: find_line(text, &format!("\"{name}\": {{"))
                    .or_else(|| find_line(text, &format!("\"{name}\""))),
                resolved: resolved.map(str::to_string),
            });
        }
        npm_lock_v1(text, as_dict(entry.get("dependencies")), depth + 1, out);
    }
}

/// The package in a yarn.lock descriptor: `x@^1`, `@s/x@npm:^1`, `a@npm:evil@1`.
fn descriptor_name(descriptor: &str) -> &str {
    let descriptor = strip_quotes(strip(descriptor));
    let Some((name, rest)) = split_at_version(descriptor) else {
        return descriptor;
    };
    let is_alias = rest
        .strip_prefix("npm:")
        .is_some_and(|r| split_at_version(r).is_some());
    if is_alias {
        real_name(name, rest).0
    } else {
        name
    }
}

fn yarn_lock(text: &str) -> Vec<Dep> {
    // Each block: the names in its header line, the line number, and its fields.
    let mut blocks: Vec<(Vec<String>, usize, HashMap<String, String>)> = Vec::new();
    for (i, line) in splitlines(text).into_iter().enumerate() {
        if strip(line).is_empty() || lstrip(line).starts_with('#') {
            continue;
        }
        if !line.starts_with(is_space) {
            let mut names: Vec<String> = Vec::new();
            for descriptor in rstrip(line).trim_end_matches(':').split(',') {
                // A local descriptor (`x@file:../x`, `x@workspace:.`) isn't from a registry.
                let name = descriptor_name(descriptor);
                if !LOCAL_DESCRIPTOR.is_match(descriptor) && !names.iter().any(|n| n == name) {
                    names.push(name.to_string());
                }
            }
            blocks.push((names, i + 1, HashMap::new()));
            continue;
        }
        if let (Some(m), Some(block)) = (YARN_FIELD.captures(line), blocks.last_mut()) {
            block
                .2
                .entry(m[1].to_string())
                .or_insert_with(|| m[2].to_string());
        }
    }
    let mut out = Vec::new();
    for (names, header, fields) in blocks {
        let field = |name: &str| fields.get(name).map(String::as_str);
        let Some(version) = field("version") else {
            continue;
        };
        if LOCAL_DESCRIPTOR.is_match(field("resolution").unwrap_or(""))
            || local_resolved(field("resolved"))
        {
            continue;
        }
        out.extend(names.into_iter().map(|name| Dep {
            name,
            version: Some(version.to_string()),
            line: Some(header),
            resolved: field("resolved").map(str::to_string),
        }));
    }
    out
}

fn pnpm_lock(text: &str) -> Vec<Dep> {
    let mut out: Vec<Dep> = Vec::new();
    let mut section = "";
    // Whether the last entry of `out` is the package being read.
    let mut open = false;
    for (i, line) in splitlines(text).into_iter().enumerate() {
        if !line.is_empty() && !line.starts_with(is_space) {
            section = strip(partition(line, ":").0);
            open = false;
            continue;
        }
        if !matches!(section, "packages" | "snapshots") {
            continue;
        }
        if let Some(m) = PNPM_KEY.captures(line) {
            let package = pnpm_package(&m[1]);
            open = package.is_some();
            out.extend(package.map(|(name, version)| Dep {
                name,
                version: Some(version),
                line: Some(i + 1),
                resolved: None,
            }));
            continue;
        }
        // A package from another registry has its tarball URL in `resolution`.
        if let (Some(m), Some(current)) =
            (PNPM_TARBALL.captures(line), out.last_mut().filter(|_| open))
        {
            current.resolved.get_or_insert_with(|| m[1].to_string());
        }
    }
    out
}

/// Split a pnpm package key: `/x/1.0.0` (v5), `/x@1.0.0` (v6) or `x@1.0.0(peer)` (v9).
fn pnpm_package(key: &str) -> Option<(String, String)> {
    let key = partition(key.strip_prefix('/').unwrap_or(key), "(").0;
    let (name, version) = split_at_version(key).or_else(|| key.rsplit_once('/'))?;
    let version = partition(version, "_").0;
    (!name.is_empty() && VERSION.is_match(version)).then(|| (name.to_string(), version.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_sort_like_semver() {
        let order = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.2.0",
            "10.0.0",
            "99999999999999999999999.0.0",
        ];
        for pair in order.windows(2) {
            assert!(version_key(pair[0]) < version_key(pair[1]), "{pair:?}");
        }
        assert!(version_key("1.0").is_none());
    }

    #[test]
    fn ranges() {
        let hit = |version: &str, spec: &str| in_range(&version_key(version).unwrap(), spec);
        assert!(hit("1.0.4", ">= 1.0.0, < 1.0.5"));
        assert!(!hit("1.0.5", ">= 1.0.0, < 1.0.5"));
        assert!(hit("1.2.3", "= 1.2.3"));
        assert!(!hit("1.2.3", "~ 1.2.3"));
        assert!(!hit("1.2.3", ""));
    }

    #[test]
    fn bundled_list_loads() {
        assert!(ADVISORIES.len() > 100_000);
    }
}
