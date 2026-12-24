//! Find `.git` folders anywhere in a tree.
//!
//! Zips often wrap the project in a top-level folder (`Python/.git/...`), and
//! a project can hold nested repos, so checks never assume `.git` sits at the
//! root.

use std::collections::BTreeSet;

use crate::gitconfig::ConfigFile;
use crate::pystr;
use crate::tree::{FileTree, read_text};

/// Every `.git` folder path, such as `.git` or `Python/.git`, sorted.
pub fn git_dirs(tree: &dyn FileTree) -> Vec<String> {
    let mut found = BTreeSet::new();
    for path in tree.entries().keys() {
        let parts: Vec<&str> = path.split('/').collect();
        // Stop at the first .git: anything deeper is git's own data.
        if let Some(i) = parts[..parts.len() - 1].iter().position(|p| *p == ".git") {
            found.insert(parts[..=i].join("/"));
        }
    }
    found.into_iter().collect()
}

/// Paths of the entries directly inside `folder`.
pub fn children(tree: &dyn FileTree, folder: &str) -> Vec<String> {
    let prefix = format!("{folder}/");
    let inside = |p: &&String| {
        p.strip_prefix(&prefix)
            .is_some_and(|rest| !rest.contains('/'))
    };
    let mut found: Vec<String> = tree.entries().keys().filter(inside).cloned().collect();
    found.sort();
    found
}

/// The project folder a `.git` folder belongs to, as a prefix ("" or "a/b/").
pub fn work_tree(git_dir: &str) -> &str {
    git_dir.strip_suffix(".git").unwrap_or(git_dir)
}

/// Join a relative path setting onto `base`; None if absolute or outside the tree.
pub fn resolve(base: &str, value: &str) -> Option<String> {
    let value = pystr::strip(value).replace('\\', "/");
    if value.is_empty() || value.starts_with(['/', '~', '$']) || value.chars().nth(1) == Some(':') {
        return None;
    }
    let joined = pystr::normpath(&format!("{base}{value}"));
    if joined == "." || joined == ".." || joined.starts_with("../") {
        return None;
    }
    Some(joined)
}

/// core.hooksPath from the repo's config, as a tree path, if it points inside.
pub fn hooks_path(tree: &dyn FileTree, git_dir: &str) -> Option<String> {
    let path = format!("{git_dir}/config");
    if !tree.entries().contains_key(&path) {
        return None;
    }
    let config = ConfigFile::parse(read_text(tree, &path)?.as_bytes()).ok()?;
    for section in config.sections() {
        if section.len() != 1 || !section[0].eq_ignore_ascii_case(b"core") {
            continue;
        }
        for (key, value) in config.items(section) {
            if key.eq_ignore_ascii_case(b"hookspath") {
                return resolve(work_tree(git_dir), &pystr::decode(value));
            }
        }
    }
    None
}
