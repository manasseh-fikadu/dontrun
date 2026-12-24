//! Scan the files as given, then every branch and tag of each repo inside them.

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::checks::{git, scan};
use crate::finding::{Finding, Severity};
use crate::gitobjects::{GitError, ObjectReader, peel_to_commit, read_refs, short_ref};
use crate::reftree::RefTree;
use crate::tree::{FileTree, Limits};

const MAX_REFS: usize = 200;

pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub refs_scanned: Vec<String>,
}

type RefKey = (Severity, &'static str, String, String);

pub fn scan_all(tree: &dyn FileTree, limits: Limits, branches: bool) -> ScanResult {
    let mut findings = scan(tree);
    if !branches {
        return ScanResult {
            findings,
            refs_scanned: Vec::new(),
        };
    }

    // A finding already in the working tree isn't repeated for each branch
    // that has it too. What's left is what a checkout would bring in.
    let seen: HashSet<Finding> = findings.iter().cloned().collect();
    // Branch-only findings are merged when they differ only in line or
    // snippet. The line and snippet shown are from the first ref.
    let mut on_refs: IndexMap<RefKey, Finding> = IndexMap::new();
    let mut scanned = Vec::new();

    let repos = git::git_dirs(tree);
    for git_dir in &repos {
        let reader = ObjectReader::new(tree, git_dir, limits.max_file_size, limits.max_total_size);
        let refs = read_refs(tree, git_dir);
        if refs.len() > MAX_REFS {
            let message = format!(
                "repo has {} branches and tags; only the first {MAX_REFS} were scanned",
                refs.len()
            );
            findings.push(Finding::new(
                Severity::Warning,
                "git-too-many-refs",
                git_dir,
                message,
            ));
        }
        // Findings per commit tree, since many refs often share one.
        let mut by_tree: HashMap<String, Vec<Finding>> = HashMap::new();
        let nested = git::work_tree(git_dir);
        for (name, sha) in refs.iter().take(MAX_REFS) {
            let mut label = short_ref(name);
            if repos.len() > 1 {
                let folder = nested.trim_end_matches('/');
                label = format!("{}: {label}", if folder.is_empty() { "." } else { folder });
            }
            let opened = peel_to_commit(&reader, sha).and_then(|commit| {
                commit
                    .map(|c| RefTree::new(&reader, &c, nested, limits))
                    .transpose()
            });
            let ref_tree = match opened {
                Ok(Some(ref_tree)) => ref_tree,
                Ok(None) => continue,
                Err(GitError::Budget) => {
                    findings.push(budget_finding(git_dir, &label));
                    break;
                }
                Err(err) => {
                    let message = format!("couldn't read {label}: {err}");
                    let rule = "git-ref-unreadable";
                    findings.push(Finding::new(Severity::Warning, rule, git_dir, message));
                    continue;
                }
            };
            scanned.push(label.clone());
            let found = by_tree
                .entry(ref_tree.tree_id.clone())
                .or_insert_with(|| scan(&ref_tree));
            if ref_tree.truncated.get() {
                findings.push(budget_finding(git_dir, &label));
            }
            for f in found.iter() {
                if seen.contains(f) {
                    continue;
                }
                let key = (f.severity, f.rule_id, f.path.clone(), f.message.clone());
                let labels = &mut on_refs.entry(key).or_insert_with(|| f.clone()).refs;
                if !labels.contains(&label) {
                    labels.push(label.clone());
                }
            }
            if ref_tree.truncated.get() {
                break;
            }
        }
    }

    findings.extend(on_refs.into_values());
    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    ScanResult {
        findings,
        refs_scanned: scanned,
    }
}

fn budget_finding(git_dir: &str, label: &str) -> Finding {
    let message = format!(
        "stopped at {label}: unpacking git objects reached the total size limit, so it and the \
         branches after it were scanned in part or not at all"
    );
    Finding::new(Severity::Warning, "git-budget-exhausted", git_dir, message)
}
