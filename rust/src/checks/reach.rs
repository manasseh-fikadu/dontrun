//! Which install files a plain install of the project runs.
//!
//! `npm install` at a project root runs the root package.json, its workspace
//! members and its `file:` and `link:` dependencies. `pip install .` runs the
//! root setup.py or pyproject.toml. An install file anywhere else runs only
//! when someone installs inside its folder, so checks report it as a warning.
//!
//! A project root is the tree root, a single folder that wraps the whole tree
//! (zips often have one), or the folder of any `.git` inside the tree.
//!
//! A file under a folder with a common app name (`backend`, `client` and so
//! on) counts as reached. Fake job assessments tell the candidate to run
//! `cd backend && npm install`, so payloads sit in those folders.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use serde_json::{Map, Value};

use super::common::parent;
use super::git::{git_dirs, work_tree};
use crate::pyjson::{self, as_dict, as_list, as_str};
use crate::pystr::{self, is_space, partition, splitlines, strip, strip_quotes};
use crate::re::{self, Re, regex_match};
use crate::tree::{FileTree, read_text};

const APP_DIRS: [&str; 7] = [
    "backend", "frontend", "server", "client", "api", "web", "app",
];

regex_match!(LOCAL_SPEC, r"^(file|link):(.+)$");
const DEP_FIELDS: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

/// The project roots of a tree and the package.json folders an install there runs.
pub struct Reach {
    roots: HashSet<String>,
    npm: HashSet<String>,
}

impl Reach {
    pub fn new(tree: &dyn FileTree) -> Reach {
        let roots = project_roots(tree);
        Reach {
            npm: npm_reach(tree, &roots),
            roots,
        }
    }

    /// True when `npm install` at a project root reads this package.json or lockfile.
    pub fn npm_reaches(&self, path: &str) -> bool {
        self.npm.contains(parent(path)) || self.pip_reaches(path)
    }

    /// True when `pip install .` at a project root runs this file.
    pub fn pip_reaches(&self, path: &str) -> bool {
        let folder = parent(path);
        self.roots.contains(folder) || in_app_dir(folder, &self.roots)
    }

    /// The deepest project root that holds `path`.
    pub fn root_of(&self, path: &str) -> &str {
        root_of(&self.roots, path)
    }
}

/// The deepest project root that holds `path`.
pub fn root_of<'r>(roots: &'r HashSet<String>, path: &str) -> &'r str {
    roots
        .iter()
        .filter(|r| path.starts_with(*r))
        .max_by_key(|r| r.len())
        .map_or("", |r| r)
}

/// Folders (as prefixes) where someone would run the project's install.
pub fn project_roots(tree: &dyn FileTree) -> HashSet<String> {
    let mut roots = HashSet::from([String::new()]);
    // The folder every entry sits in: a zip's wrapper folder, or the folder of
    // a nested repo when this is one of its branches.
    let folders: Vec<Vec<&str>> = tree
        .entries()
        .keys()
        .filter(|p| !p.starts_with("__MACOSX/"))
        .map(|p| {
            let mut parts: Vec<&str> = p.split('/').collect();
            parts.pop();
            parts
        })
        .collect();
    if let Some((first, rest)) = folders.split_first() {
        let mut common = &first[..];
        for parts in rest {
            let same = common.iter().zip(parts).take_while(|(a, b)| a == b).count();
            common = &common[..same];
        }
        if !common.is_empty() {
            roots.insert(format!("{}/", common.join("/")));
        }
    }
    roots.extend(git_dirs(tree).iter().map(|g| work_tree(g).to_string()));
    roots
}

fn in_app_dir(folder: &str, roots: &HashSet<String>) -> bool {
    let rest = &folder[root_of(roots, folder).len()..];
    super::common::folders(rest).any(|part| APP_DIRS.contains(&part.to_lowercase().as_str()))
}

/// Folders (as prefixes) whose package.json an install at a root runs.
fn npm_reach(tree: &dyn FileTree, roots: &HashSet<String>) -> HashSet<String> {
    let mut folders: HashSet<&str> = tree
        .entries()
        .keys()
        .filter(|f| f.ends_with("/package.json"))
        .map(|f| parent(f))
        .collect();
    if tree.entries().contains_key("package.json") {
        folders.insert("");
    }
    let mut todo: Vec<String> = roots
        .iter()
        .filter(|r| folders.contains(r.as_str()))
        .cloned()
        .collect();
    for root in roots {
        let globs = workspace_globs(tree, root);
        for folder in &folders {
            let Some(rel) = folder.strip_prefix(root.as_str()) else {
                continue;
            };
            let rel = rel.trim_end_matches('/');
            if !rel.is_empty() && globs.iter().any(|g| g.is_match(rel)) {
                todo.push(folder.to_string());
            }
        }
    }
    let mut reached = HashSet::new();
    while let Some(folder) = todo.pop() {
        if reached.contains(&folder) {
            continue;
        }
        let deps = local_deps(tree, &folder);
        todo.extend(deps.into_iter().filter(|t| folders.contains(t.as_str())));
        reached.insert(folder);
    }
    reached
}

fn workspace_globs(tree: &dyn FileTree, root: &str) -> Vec<Arc<Re>> {
    let pkg = package(tree, &format!("{root}package.json"));
    let workspaces = pkg.get("workspaces");
    let mut listed = as_list(workspaces);
    if listed.is_empty() {
        listed = as_list(as_dict(workspaces).get("packages"));
    }
    let mut patterns: Vec<String> = listed
        .iter()
        .filter_map(|v| v.as_str())
        .map(str::to_string)
        .collect();
    let yaml = format!("{root}pnpm-workspace.yaml");
    if tree.entries().contains_key(&yaml) {
        patterns.extend(pnpm_packages(&read_text(tree, &yaml).unwrap_or_default()));
    }
    let used = patterns
        .iter()
        .map(|p| strip(p))
        .filter(|p| !p.is_empty() && !p.starts_with('!'));
    used.map(glob).collect()
}

/// The `packages:` list of a pnpm-workspace.yaml, read without a YAML parser.
fn pnpm_packages(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in splitlines(text) {
        let item = strip(line);
        if item.is_empty() || item.starts_with('#') {
            continue;
        }
        if !line.starts_with(is_space) {
            let (key, rest) = partition(line, ":");
            inside = strip(key) == "packages";
            if inside && strip(rest).starts_with('[') {
                let listed = rest.trim_matches([' ', '[', ']']);
                out.extend(
                    listed
                        .split(',')
                        .map(|v| strip_quotes(strip(v)).to_string()),
                );
                inside = false;
            }
            continue;
        }
        if inside && item.starts_with('-') {
            out.push(strip_quotes(strip(partition(&item[1..], " #").0)).to_string());
        }
    }
    out
}

/// A workspace glob as a regex on folder paths. Unknown syntax matches more, not less.
fn glob(pattern: &str) -> Arc<Re> {
    static CACHE: LazyLock<Mutex<HashMap<String, Arc<Re>>>> = LazyLock::new(Mutex::default);
    let mut cache = CACHE.lock().expect("nothing panics while holding this");
    if let Some(found) = cache.get(pattern) {
        return found.clone();
    }
    let short = pattern
        .strip_prefix("./")
        .unwrap_or(pattern)
        .trim_end_matches('/');
    let mut out = String::new();
    let mut rest = short;
    while let Some(c) = rest.chars().next() {
        if let Some(after) = rest.strip_prefix("**") {
            out.push_str(".*");
            rest = after;
            continue;
        }
        match c {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '{' | '[' => {
                out.push_str(".*"); // braces and classes: match anything here
                rest = rest
                    .split_once(if c == '{' { '}' } else { ']' })
                    .map_or("", |(_, r)| r);
                continue;
            }
            _ => out.push_str(&re::escape(&c.to_string())),
        }
        rest = &rest[c.len_utf8()..];
    }
    let compiled = Arc::new(re::full(&out, ""));
    cache.insert(pattern.to_string(), compiled.clone());
    compiled
}

fn local_deps(tree: &dyn FileTree, folder: &str) -> Vec<String> {
    let pkg = package(tree, &format!("{folder}package.json"));
    let mut out = Vec::new();
    for field in DEP_FIELDS {
        for spec in as_dict(pkg.get(field)).values() {
            let Some(m) = LOCAL_SPEC.captures(as_str(Some(spec)).unwrap_or("")) else {
                continue;
            };
            let local = strip(m.get(2).map_or("", |g| g.as_str()));
            let joined = if local.starts_with('/') {
                local.to_string()
            } else {
                format!("{}/{local}", if folder.is_empty() { "." } else { folder })
            };
            let target = pystr::normpath(&joined);
            if target == "." {
                out.push(String::new());
            } else if !target.starts_with("..") {
                out.push(format!("{target}/"));
            }
        }
    }
    out
}

fn package(tree: &dyn FileTree, path: &str) -> Map<String, Value> {
    if !tree.entries().contains_key(path) {
        return Map::new();
    }
    match pyjson::parse(&read_text(tree, path).unwrap_or_default()) {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    }
}
