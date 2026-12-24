//! The check registry and the scan entry point.

use std::collections::HashSet;

use crate::finding::Finding;
use crate::tree::FileTree;

mod ai_agents;
mod common;
mod content;
mod editors;
pub mod git;
mod git_config;
mod git_files;
mod git_hooks;
mod javascript;
mod npm_packages;
mod python;
mod reach;
mod shell_env;

type Check = fn(&dyn FileTree) -> Vec<Finding>;

const CHECKS: [Check; 10] = [
    git_hooks::check,
    git_config::check,
    git_files::check,
    editors::check,
    ai_agents::check,
    javascript::check,
    npm_packages::check,
    python::check,
    shell_env::check,
    content::check,
];

/// Run every check and return all findings, most severe first.
pub fn scan(tree: &dyn FileTree) -> Vec<Finding> {
    let mut findings: Vec<Finding> = CHECKS.iter().flat_map(|check| check(tree)).collect();
    // A file a specific check already reported doesn't also get the generic
    // content findings, which would repeat the same line. Indicators and
    // fake file types still show, since they add something new.
    let is_content = |f: &Finding| f.rule_id.starts_with("content-");
    let specific: HashSet<String> = findings
        .iter()
        .filter(|f| !is_content(f))
        .map(|f| f.path.clone())
        .collect();
    findings.retain(|f| !(is_content(f) && specific.contains(&f.path)));
    findings.extend(tree.issues().into_iter().filter(|i| !is_noise(i)));
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert(f.clone()));
    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    findings
}

fn is_noise(issue: &Finding) -> bool {
    issue.rule_id == "file-too-large"
        && (common::is_vendored(&issue.path) || common::in_cache_dir(&issue.path))
}
