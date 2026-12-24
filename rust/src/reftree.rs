//! A FileTree for the files of one git commit, read straight from `.git`.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use unicode_normalization::UnicodeNormalization;

use crate::finding::{Finding, Severity};
use crate::gitobjects::{BLOB, GitError, ObjectReader};
use crate::pystr;
use crate::tree::{ContentMemo, Entries, Entry, FileTree, Limits};

const MAX_TREE_DEPTH: usize = 100;
const GITLINK: u32 = 0o160000;

/// The files of a commit, with paths under a prefix (the repo's folder in the scan).
pub struct RefTree<'r> {
    reader: &'r ObjectReader<'r>,
    limits: Limits,
    entries: Entries,
    issues: RefCell<Vec<Finding>>,
    blobs: HashMap<String, String>,
    /// Set when reads stopped at the total size limit; the scanner reports it once.
    pub truncated: Cell<bool>,
    pub tree_id: String,
}

impl<'r> RefTree<'r> {
    pub fn new(
        reader: &'r ObjectReader<'r>,
        commit: &str,
        prefix: &str,
        limits: Limits,
    ) -> Result<RefTree<'r>, GitError> {
        let mut tree = RefTree {
            reader,
            limits,
            entries: Entries::new(),
            issues: RefCell::default(),
            blobs: HashMap::new(),
            truncated: Cell::new(false),
            tree_id: reader.commit_tree(commit)?,
        };
        tree.walk(prefix)?;
        Ok(tree)
    }

    fn issue(&self, severity: Severity, rule: &'static str, path: &str, message: &str) {
        self.issues
            .borrow_mut()
            .push(Finding::new(severity, rule, path, message));
    }

    fn walk(&mut self, prefix: &str) -> Result<(), GitError> {
        let mut stack = vec![(self.tree_id.clone(), prefix.to_string(), 0)];
        while let Some((sha, folder, depth)) = stack.pop() {
            if depth > MAX_TREE_DEPTH {
                let at = if folder.is_empty() { "." } else { &folder };
                self.issue(Severity::Warning, "git-tree-too-deep", at, "not scanned");
                continue;
            }
            let items = match self.reader.tree_items(&sha) {
                Ok(items) => items,
                Err(err) if depth == 0 || matches!(err, GitError::Budget) => return Err(err),
                Err(err) => {
                    let message = format!("not scanned: {err}");
                    self.issue(Severity::Warning, "unreadable", &folder, &message);
                    continue;
                }
            };
            for item in items {
                let name = pystr::decode(&item.name);
                let path = format!("{folder}{name}");
                if unsafe_name(&name) {
                    let message = "the commit holds a path that git refuses to check out on \
                                   current versions; older ones write it into .git or outside \
                                   the project";
                    self.issue(Severity::Critical, "git-tree-unsafe-path", &path, message);
                    continue;
                }
                let kind = item.mode & 0o170000;
                if kind == 0o040000 {
                    stack.push((item.sha, format!("{path}/"), depth + 1));
                } else if item.mode == GITLINK {
                    // A submodule commit; its files aren't in this repo.
                } else if self.entries.len() >= self.limits.max_entries {
                    let message = "stopped here: the commit has more files than the entry limit";
                    self.issue(
                        Severity::Warning,
                        "git-tree-too-many-entries",
                        &path,
                        message,
                    );
                    return Ok(());
                } else if kind == 0o120000 {
                    if let Some(target) = self.blob(&path, &item.sha, 4096) {
                        self.entries
                            .insert(path, Entry::symlink(pystr::decode(&target)));
                    }
                } else {
                    self.blobs.insert(path.clone(), item.sha);
                    self.entries.insert(path, Entry::file(None));
                }
            }
        }
        Ok(())
    }

    fn blob(&self, path: &str, sha: &str, limit: u64) -> Option<Vec<u8>> {
        if self.truncated.get() {
            return None;
        }
        let why = match self.reader.get(sha) {
            Err(GitError::Budget) => {
                self.truncated.set(true);
                return None;
            }
            Err(err) => format!("not scanned: {err}"),
            Ok((kind, _)) if kind != BLOB => "not scanned: not a blob".to_string(),
            Ok((_, data)) if data.len() as u64 > limit => {
                let message = "not scanned: over the limit";
                self.issue(Severity::Warning, "file-too-large", path, message);
                return None;
            }
            Ok((_, data)) => return Some(data.to_vec()),
        };
        self.issue(Severity::Warning, "unreadable", path, &why);
        None
    }
}

impl FileTree for RefTree<'_> {
    fn entries(&self) -> &Entries {
        &self.entries
    }

    fn issues(&self) -> Vec<Finding> {
        self.issues.borrow().clone()
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        self.blob(path, self.blobs.get(path)?, self.limits.max_file_size)
    }

    fn blob_id(&self, path: &str) -> Option<&str> {
        self.blobs.get(path).map(String::as_str)
    }

    fn content_memo(&self) -> Option<&ContentMemo> {
        Some(&self.reader.content_memo)
    }
}

/// Names git refuses on checkout: `.`, `..`, and `.git` in its disguises.
///
/// NTFS ignores trailing dots and spaces and knows the 8.3 name GIT~1. HFS+
/// ignores some invisible characters. Each of these was a real git CVE.
fn unsafe_name(name: &str) -> bool {
    if matches!(name, "" | "." | "..") || name.contains(['/', '\\']) {
        return true;
    }
    let invisible = |c: &char| {
        matches!(
            c,
            '\u{200b}'..='\u{200f}' | '\u{feff}' | '\u{202a}' | '\u{202e}'
        )
    };
    let folded: String = name.nfc().filter(|c| !invisible(c)).collect();
    let folded = folded.to_lowercase();
    let folded = folded.trim_end_matches(['.', ' ']);
    matches!(folded, ".git" | "git~1") || folded.starts_with(".git:")
}
