//! Hooks in `.git/hooks`: scripts git runs on its own during normal commands.

use std::collections::BTreeSet;

use super::common::{basename, first_suspicious_line, is_vendored, pick_line, suspicious};
use super::git::{children, git_dirs, hooks_path};
use crate::finding::{Finding, Severity};
use crate::tree::{FileTree, read_text};

const COMMIT: &str = "on git commit";
const PUSH_RECEIVE: &str = "when someone pushes to this repo";

/// From githooks(5). Finishes "git runs this hook ...".
fn trigger(name: &str) -> Option<&'static str> {
    Some(match name {
        "applypatch-msg" | "pre-applypatch" | "post-applypatch" => "on git am",
        "pre-commit" | "prepare-commit-msg" | "commit-msg" | "post-commit" => COMMIT,
        "pre-merge-commit" => "on git merge",
        "pre-rebase" => "on git rebase",
        "post-checkout" => "on git checkout and git switch",
        "post-merge" => "on git merge and git pull",
        "pre-push" => "on git push",
        "pre-receive" | "update" | "proc-receive" | "post-receive" | "post-update"
        | "push-to-checkout" => PUSH_RECEIVE,
        "reference-transaction" => "whenever a ref changes: commit, checkout, fetch and more",
        "pre-auto-gc" => "on git gc --auto, which commit, merge and fetch start",
        "post-rewrite" => "on git commit --amend and git rebase",
        "sendemail-validate" => "on git send-email",
        "fsmonitor-watchman" => "on git status and most other commands, if core.fsmonitor names it",
        "post-index-change" => "whenever git writes the index: status, add, checkout and more",
        "p4-changelist" | "p4-prepare-changelist" | "p4-post-changelist" | "p4-pre-submit" => {
            "on git p4 submit"
        }
        _ => return None,
    })
}

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let mut out = Vec::new();
    // A normal clone never brings .git/hooks along, so any hook shipped there
    // was put there on purpose: always critical.
    let mut committed = BTreeSet::new();
    for git_dir in git_dirs(tree) {
        for path in children(tree, &format!("{git_dir}/hooks")) {
            // git never runs *.sample files.
            if !path.ends_with(".sample") {
                out.push(hook_finding(tree, &path));
            }
        }
        committed.extend(hooks_path(tree, &git_dir));
    }

    // Hook folders committed to the project (core.hooksPath targets, husky)
    // are normal; report only hooks in them that look like they fetch or decode.
    for path in tree.entries().keys() {
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let is_husky = basename(folder) == ".husky" || folder.ends_with(".husky/_");
        if is_husky && !is_vendored(path) {
            committed.insert(folder.to_string());
        }
    }
    for folder in committed {
        for path in children(tree, &folder) {
            let Some(when) = trigger(basename(&path)) else {
                continue;
            };
            let Some(text) = read_text(tree, &path).filter(|t| suspicious(t)) else {
                continue;
            };
            let message = format!("this project installs it as a git hook, which runs {when}");
            let mut finding =
                Finding::new(Severity::Critical, "git-hook-committed", &path, message);
            if let Some((line, snippet)) = first_suspicious_line(&text) {
                (finding.line, finding.snippet) = (Some(line), Some(snippet));
            }
            out.push(finding);
        }
    }
    out
}

fn hook_finding(tree: &dyn FileTree, path: &str) -> Finding {
    let (line, snippet) = match &tree.entries()[path].link_target {
        Some(target) => (None, Some(format!("symlink to {target}"))),
        None => pick_line(read_text(tree, path).as_deref()),
    };
    let mut finding = match trigger(basename(path)) {
        Some(when) => {
            let message = format!("git runs this hook {when}");
            Finding::new(Severity::Critical, "git-hook", path, message)
        }
        None => {
            let message = "file in the hooks folder with a name git doesn't run; check whether \
                           another hook calls it";
            Finding::new(Severity::Warning, "git-hook-unknown", path, message)
        }
    };
    (finding.line, finding.snippet) = (line, snippet);
    finding
}
