//! Keys in `.git/config` that make git run a command.
//!
//! A repo's own config is trusted by git, so a key like `core.fsmonitor` runs
//! its value on `git status`. That is why dontrun never runs git on a scanned
//! repo.

use std::sync::LazyLock;

use super::git::git_dirs;
use crate::finding::{Finding, Severity};
use crate::gitconfig::ConfigFile;
use crate::pystr::{decode, lstrip, splitlines, strip};
use crate::re::{self, Re, regex_full};
use crate::tree::{FileTree, read_text};

/// Config files git reads from inside the repo. config.worktree applies when
/// extensions.worktreeConfig is on.
const CONFIG_FILES: [&str; 2] = ["config", "config.worktree"];

struct Rule {
    pattern: Re,
    severity: Severity,
    when: &'static str,
}

// Names are section(.subsection).key with section and key lowercased, since
// git compares those case-insensitively. Subsections keep their case.
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Severity::{Critical, Warning};
    let rows = [
        (
            r"core\.fsmonitor",
            "on git status and most other commands, and on cd if your shell prompt shows git status",
            Critical,
        ),
        (
            r"core\.hookspath",
            "on every hook event, from the folder it names",
            Critical,
        ),
        (r"core\.pager", "on git log, diff and show", Critical),
        (
            r"pager\..+",
            "when the named git command pages its output",
            Critical,
        ),
        (
            r"core\.sshcommand",
            "on fetch, pull and push over SSH",
            Critical,
        ),
        (
            r"core\.gitproxy",
            "on fetch over the git:// protocol",
            Critical,
        ),
        (r"core\.askpass", "when git asks for a password", Critical),
        (
            r"core\.editor",
            "on git commit, tag and rebase -i",
            Critical,
        ),
        (r"sequence\.editor", "on git rebase -i", Critical),
        (
            r"credential(\..+)?\.helper",
            "on fetch, pull and push that need credentials",
            Critical,
        ),
        (
            r"filter\..+\.(smudge|clean|process)",
            "on checkout, add and status, for files that .gitattributes assigns to the filter",
            Critical,
        ),
        (r"diff\.external", "on git diff", Critical),
        (
            r"diff\..+\.(textconv|command)",
            "on git diff and log -p, for files that .gitattributes assigns to it",
            Critical,
        ),
        (
            r"merge\..+\.driver",
            "on merges, for files that .gitattributes assigns to it",
            Critical,
        ),
        (
            r"gpg(\..+)?\.program",
            "on signed commits and tags, and on git log --show-signature",
            Critical,
        ),
        (
            r"remote\..+\.(uploadpack|receivepack)",
            "on fetch and push to that remote",
            Critical,
        ),
        (r"interactive\.difffilter", "on git add -p", Critical),
        (
            r"(difftool|mergetool)\..+\.cmd",
            "on git difftool and mergetool",
            Warning,
        ),
        (
            r"browser\..+\.(cmd|path)|web\.browser",
            "on git help --web and instaweb",
            Warning,
        ),
        (
            r"core\.worktree",
            "it moves the working tree somewhere else",
            Warning,
        ),
    ];
    let rule = |(pattern, when, severity)| Rule {
        pattern: re::full(pattern, ""),
        severity,
        when,
    };
    rows.into_iter().map(rule).collect()
});

const BOOLEAN: [&str; 9] = ["", "true", "false", "yes", "no", "on", "off", "1", "0"];

// A pager or editor set to one of these is odd in a repo's config but harmless.
regex_full!(
    PLAIN_PROGRAMS,
    r"(less|more|cat|vi|vim|nvim|nano|emacs|code --wait)( -[A-Za-z]+)*"
);

// Keys worth a look when the file doesn't parse.
static FALLBACK_KEYS: LazyLock<Re> = LazyLock::new(|| {
    let keys = concat!(
        r"\s*(fsmonitor|hookspath|pager|sshcommand|gitproxy|askpass|editor|helper|smudge|clean|",
        r"process|external|textconv|command|driver|program|uploadpack|receivepack|path)\s*=",
    );
    re::anchored(keys, "i")
});

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let mut out = Vec::new();
    for git_dir in git_dirs(tree) {
        for name in CONFIG_FILES {
            let path = format!("{git_dir}/{name}");
            if tree.entries().contains_key(&path) {
                check_file(tree, &path, &mut out);
            }
        }
    }
    out
}

fn check_file(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let lines = splitlines(&text);
    let config = match ConfigFile::parse(text.as_bytes()) {
        Ok(config) => config,
        Err(err) => {
            let message = format!(
                "dontrun can't parse this config ({err}); git would refuse it too. Lines that \
                 look like command settings follow."
            );
            out.push(Finding::new(
                Severity::Warning,
                "git-config-unparsable",
                path,
                message,
            ));
            for (i, line) in lines
                .iter()
                .enumerate()
                .filter(|(_, l)| FALLBACK_KEYS.is_match(l))
            {
                let rule = "git-config-suspicious-line";
                let message = "line looks like a command setting";
                out.push(
                    Finding::new(Severity::Warning, rule, path, message)
                        .line(i + 1)
                        .snippet(line),
                );
            }
            return;
        }
    };
    for section in config.sections() {
        for (raw_key, raw_value) in config.items(section) {
            let mut name = decode(&section[0]).to_lowercase();
            if let Some(sub) = section.get(1) {
                name = format!("{name}.{}", decode(sub));
            }
            let key = decode(raw_key);
            let name = format!("{name}.{}", key.to_lowercase());
            let value = decode(raw_value);
            let Some((severity, rule, message)) = judge(&name, &value) else {
                continue;
            };
            out.push(
                Finding::new(severity, rule, path, message)
                    .line(key_line(&lines, &key))
                    .snippet(&format!("{name} = {value}")),
            );
        }
    }
}

/// (severity, rule id, message) for a config key, or None if it's fine.
fn judge(name: &str, value: &str) -> Option<(Severity, &'static str, String)> {
    if let Some(alias) = name.strip_prefix("alias.") {
        let message = format!("alias runs a shell command when you type git {alias}");
        let is_shell = lstrip(value).starts_with('!');
        return is_shell.then_some((Severity::Warning, "git-config-shell-alias", message));
    }
    if name == "include.path" || (name.starts_with("includeif.") && name.ends_with(".path")) {
        let message = "loads more config from another file; dontrun doesn't follow includes yet";
        return Some((Severity::Warning, "git-config-include", message.into()));
    }
    let rule = RULES.iter().find(|r| r.pattern.is_match(name))?;
    let value = strip(value);
    if name == "core.fsmonitor" && BOOLEAN.contains(&value.to_lowercase().as_str()) {
        return None; // true/false selects git's built-in daemon, not a command
    }
    let mut severity = rule.severity;
    if matches!(name, "core.pager" | "core.editor" | "sequence.editor")
        && PLAIN_PROGRAMS.is_match(value)
    {
        severity = Severity::Warning;
    }
    if name == "core.hookspath" {
        if matches!(value.trim_end_matches('/'), ".husky" | ".husky/_") {
            severity = Severity::Warning;
        }
        let message = "git runs hooks from the folder this names instead of .git/hooks";
        return Some((severity, "git-config-command", message.into()));
    }
    let message = format!("git runs this value as a command {}", rule.when);
    Some((severity, "git-config-command", message))
}

fn key_line(lines: &[&str], key: &str) -> Option<usize> {
    let pattern = re::anchored(&format!(r"\s*{}\s*(=|$)", re::escape(key)), "i");
    lines
        .iter()
        .position(|line| pattern.is_match(line))
        .map(|i| i + 1)
}
