//! `.gitattributes` and `.gitmodules`: committed files that steer what git runs.

use std::cell::OnceCell;

use super::common::{basename, is_vendored};
use crate::finding::{Finding, Severity};
use crate::gitconfig::ConfigFile;
use crate::pystr::{decode, repr, splitlines, strip};
use crate::re::{self, regex};
use crate::tree::{FileTree, read_text};

// Drivers that need no config, or that are too common to report. Built-in
// diff drivers only change hunk headers; they never run a command. `merge=ours`
// is a common convention that users define as `git config merge.ours.driver true`.
const KNOWN_MERGE: [&str; 5] = ["lfs", "text", "binary", "union", "ours"];
const KNOWN_DIFF: [&str; 27] = [
    "lfs",
    "ada",
    "bash",
    "bibtex",
    "cpp",
    "csharp",
    "css",
    "dts",
    "elixir",
    "fortran",
    "fountain",
    "golang",
    "html",
    "java",
    "kotlin",
    "markdown",
    "matlab",
    "objc",
    "pascal",
    "perl",
    "php",
    "python",
    "ruby",
    "rust",
    "scheme",
    "tex",
    "astextplain",
];

fn is_known(kind: &str, driver: &str) -> bool {
    match kind {
        "merge" => KNOWN_MERGE.contains(&driver),
        "diff" => KNOWN_DIFF.contains(&driver),
        _ => driver == "lfs",
    }
}

regex!(DRIVER_ATTR, r"(?<![\w-])(filter|diff|merge)=([^\s]+)");

/// Files bigger than this aren't searched for driver definitions.
const DEFINITION_MAX: u64 = 1024 * 1024;

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let defined = Definitions {
        tree,
        texts: OnceCell::new(),
    };
    let mut out = Vec::new();
    for path in tree.entries().keys() {
        if is_vendored(path) {
            continue;
        }
        let name = basename(path);
        if name == ".gitattributes" || path.ends_with(".git/info/attributes") {
            attributes(tree, path, &defined, &mut out);
        } else if name == ".gitmodules" {
            modules(tree, path, &mut out);
        }
    }
    out
}

/// Finds files in the tree that define a driver.
///
/// A repo can't ship git config that git reads on clone, so a driver runs a
/// command only if some config defines it. That config comes from a setup
/// script, a doc that says which `git config` line to run, or a shipped
/// `.git/config`. With none of those in the tree, the attribute does nothing
/// unless the user's own config already has the driver. Reading every file is
/// slow, so it happens once, and only when an unknown driver shows up.
struct Definitions<'t> {
    tree: &'t dyn FileTree,
    texts: OnceCell<Vec<String>>,
}

impl Definitions<'_> {
    fn has(&self, kind: &str, driver: &str) -> bool {
        let texts = self.texts.get_or_init(|| self.read());
        let dotted = format!("{kind}.{driver}.").to_lowercase();
        let section = re::compile(
            &format!(r#"\[\s*{kind}\s+"{}"\s*\]"#, re::escape(driver)),
            "i",
        );
        texts
            .iter()
            .any(|t| t.contains(&dotted) || section.is_match(t))
    }

    fn read(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (path, entry) in self.tree.entries() {
            if !entry.is_file() || is_vendored(path) {
                continue;
            }
            if entry.size.is_some_and(|size| size > DEFINITION_MAX) {
                continue;
            }
            if basename(path) == ".gitattributes" || format!("/{path}").contains("/.git/objects/") {
                continue;
            }
            if let Some(data) = self.tree.read(path)
                && !data[..data.len().min(8000)].contains(&0)
            {
                out.push(decode(&data).to_lowercase());
            }
        }
        out
    }
}

fn attributes(tree: &dyn FileTree, path: &str, defined: &Definitions, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    for (i, line) in splitlines(&text).into_iter().enumerate() {
        let stripped = strip(line);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        for m in DRIVER_ATTR.captures_iter(stripped) {
            let (kind, driver) = (&m[1], &m[2]);
            if is_known(kind, driver) || !defined.has(kind, driver) {
                continue;
            }
            let message = format!(
                "assigns files to the {kind} driver {}, and a file in the project defines \
                 {kind}.{driver}. git runs that driver's command on checkout, diff or merge once \
                 a git config holds the definition.",
                repr(driver)
            );
            out.push(
                Finding::new(Severity::Warning, "gitattributes-driver", path, message)
                    .line(i + 1)
                    .snippet(stripped),
            );
        }
    }
}

fn modules(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    // git refuses an unparsable .gitmodules too.
    let Ok(config) = ConfigFile::parse(text.as_bytes()) else {
        return;
    };
    let lines = splitlines(&text);
    for section in config.sections() {
        if !section[0].eq_ignore_ascii_case(b"submodule") || section.len() < 2 {
            continue;
        }
        for (raw_key, raw_value) in config.items(section) {
            let key = decode(raw_key).to_lowercase();
            let value = decode(raw_value);
            let value = strip(&value);
            let Some((severity, message)) = judge_module(&key, value) else {
                continue;
            };
            let line = lines
                .iter()
                .position(|l| l.to_lowercase().contains(&key) && l.contains(value));
            out.push(
                Finding::new(severity, "gitmodules", path, message)
                    .line(line.map(|i| i + 1))
                    .snippet(&format!("{key} = {value}")),
            );
        }
    }
}

fn judge_module(key: &str, value: &str) -> Option<(Severity, &'static str)> {
    match key {
        "path" => {
            let slashed = value.replace('\\', "/");
            let bad_part = |p: &str| p == ".." || p.to_lowercase() == ".git";
            (value.starts_with('/') || slashed.split('/').any(bad_part)).then_some((
                Severity::Critical,
                "submodule path escapes the project or points into .git; old git versions write \
                 hooks through paths like this",
            ))
        }
        "url" if value.starts_with('-') => Some((
            Severity::Critical,
            "submodule URL starts with '-', which old git versions pass to ssh as an option",
        )),
        "url" => {
            let lower = value.to_lowercase();
            (lower.starts_with("ext::") || lower.starts_with("fd::")).then_some((
                Severity::Warning,
                "submodule URL uses a transport that runs a command; git blocks it unless \
                 protocol.allow lets it through",
            ))
        }
        "update" if value.starts_with('!') => Some((
            Severity::Warning,
            "submodule update runs a shell command; current git ignores this in .gitmodules",
        )),
        _ => None,
    }
}
