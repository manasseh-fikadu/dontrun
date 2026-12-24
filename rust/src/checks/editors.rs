//! Editor config that runs commands when you open the folder or start working.
//!
//! VS Code asks before trusting a workspace, but one click on "Yes, I trust
//! the authors" is enough for everything below to run.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::common::{basename, find_line, find_line_from, is_vendored, parent, suspicious};
use super::git::resolve;
use crate::finding::{Finding, Severity};
use crate::pyjson::{self, as_dict, as_list, as_str, command_text, py_str};
use crate::pystr::{head, repr, splitlines};
use crate::re::{regex, regex_full};
use crate::tree::{FileTree, read_text};

// Settings whose value VS Code or an extension runs as a program.
regex_full!(
    EXEC_SETTINGS,
    concat!(
        r"python\.(defaultInterpreterPath|pythonPath|condaPath|poetryPath|pipenvPath)|",
        r"git\.path|typescript\.tsdk|js/ts\.tsdk|eslint\.nodePath|eslint\.runtime|",
        r"go\.(goroot|alternateTools\..+)|rust-analyzer\.server\.path|php\.validate\.executablePath|",
        r"terminal\.integrated\.(shell|automationShell)\..+|terminal\.integrated\.profiles\..+\.path|",
        r"[\w.-]+\.(executablePath|serverPath|interpreterPath|commandPath)",
    )
);

/// Environment variables that load code into every process started with them.
const LOADER_ENV: [&str; 11] = [
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PERL5OPT",
    "RUBYOPT",
    "GIT_SSH_COMMAND",
];

const DEVCONTAINER_HOOKS: [(&str, Severity, &str); 6] = [
    (
        "initializeCommand",
        Severity::Critical,
        "on your own machine, before the container starts",
    ),
    (
        "onCreateCommand",
        Severity::Warning,
        "inside the container when it's created",
    ),
    (
        "updateContentCommand",
        Severity::Warning,
        "inside the container when it's created",
    ),
    (
        "postCreateCommand",
        Severity::Warning,
        "inside the container after it's created",
    ),
    (
        "postStartCommand",
        Severity::Warning,
        "inside the container every time it starts",
    ),
    (
        "postAttachCommand",
        Severity::Warning,
        "inside the container every time you attach",
    ),
];

regex!(
    HOME_MOUNT,
    r"source=(\$\{localEnv:(HOME|USERPROFILE)\}|~|/Users/|/home/)"
);

/// JetBrains features that run commands without being asked each time.
const IDEA_AUTORUN: [(&str, &str); 3] = [
    (
        "ProjectStartupTaskManager",
        "a startup task, which runs when the project opens",
    ),
    (
        "ProjectStartupSharedConfiguration",
        "a startup task, which runs when the project opens",
    ),
    (
        "ProjectTasksOptions",
        "a file watcher, which runs a command whenever a matching file changes",
    ),
];

type Object = Map<String, Value>;

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let mut out = Vec::new();
    for path in tree.entries().keys() {
        if is_vendored(path) {
            continue;
        }
        let name = basename(path);
        if path.ends_with(".vscode/tasks.json") {
            vscode_tasks(tree, path, &mut out);
        } else if path.ends_with(".vscode/settings.json") || name.ends_with(".code-workspace") {
            vscode_settings(tree, path, &mut out);
        } else if matches!(name, "devcontainer.json" | ".devcontainer.json") {
            devcontainer(tree, path, &mut out);
        } else if format!("/{path}").contains("/.idea/") && name.ends_with(".xml") {
            idea(tree, path, &mut out);
        }
    }
    out
}

fn vscode_tasks(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let rule = "vscode-task-folder-open";
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let doc = pyjson::parse_jsonc(&text).filter(|d| !d.is_null());
    let Some(doc) = doc else {
        if let Some(line) = find_line(&text, "folderOpen") {
            let message =
                "a task runs when the folder opens (file didn't parse; found by text match)";
            out.push(
                Finding::new(Severity::Critical, rule, path, message)
                    .line(line)
                    .snippet(splitlines(&text)[line - 1]),
            );
        }
        return;
    };
    let tasks: Vec<&Object> = as_list(as_dict(Some(&doc)).get("tasks"))
        .iter()
        .map(|t| as_dict(Some(t)))
        .collect();
    let label_of = |t: &Object| {
        as_str(t.get("label"))
            .filter(|l| !l.is_empty())
            .map(String::from)
    };
    let by_label: HashMap<String, &Object> = tasks
        .iter()
        .filter_map(|t| Some((label_of(t)?, *t)))
        .collect();
    for &task in &tasks {
        if as_str(as_dict(task.get("runOptions")).get("runOn")) != Some("folderOpen") {
            continue;
        }
        let label = label_of(task).unwrap_or_else(|| "unnamed".into());
        // A task with no command of its own runs the tasks it depends on.
        let dependency = if task_commands(task).is_empty() {
            first_dependency(task, &by_label)
        } else {
            None
        };
        let runs = dependency.unwrap_or(task);
        let parts = [
            command_text(runs.get("command")),
            command_text(runs.get("args")),
        ];
        let mut command = parts.into_iter().flatten().collect::<Vec<_>>().join(" ");
        for os in ["osx", "linux", "windows"] {
            if let Some(extra) = command_text(as_dict(runs.get(os)).get("command")) {
                command.push_str(&format!(" | {os}: {extra}"));
            }
        }
        let runs_label = label_of(runs).unwrap_or_else(|| label.clone());
        let mut message = format!("task {} runs when VS Code opens the folder", repr(&label));
        if dependency.is_some_and(|d| !std::ptr::eq(d, task)) {
            message.push_str(&format!(", and runs task {} first", repr(&runs_label)));
        }
        let line = command_line(&text, runs, &runs_label)
            .or_else(|| find_line(&text, &format!("\"{label}\"")))
            .or_else(|| find_line(&text, "folderOpen"));
        let mut finding = Finding::new(Severity::Critical, rule, path, message).line(line);
        if !command.is_empty() {
            finding = finding.snippet(&command);
        }
        out.push(finding);
    }
}

/// The task's command and its osx, linux and windows commands, each with its args.
fn task_commands(task: &Object) -> Vec<(&str, Vec<&str>)> {
    let systems = ["osx", "linux", "windows"].map(|k| as_dict(task.get(k)));
    let parts = std::iter::once(task).chain(systems);
    let mut found = Vec::new();
    for part in parts {
        if let Some(command) = as_str(part.get("command")).filter(|c| !c.is_empty()) {
            found.push((
                command,
                as_list(part.get("args"))
                    .iter()
                    .filter_map(Value::as_str)
                    .collect(),
            ));
        }
    }
    found
}

fn first_dependency<'a>(
    task: &Object,
    by_label: &HashMap<String, &'a Object>,
) -> Option<&'a Object> {
    let depends = task.get("dependsOn")?;
    let names = if depends.is_string() {
        std::slice::from_ref(depends)
    } else {
        as_list(Some(depends))
    };
    let deps = names
        .iter()
        .filter_map(|n| by_label.get(n.as_str()?).copied());
    deps.into_iter().find(|dep| !task_commands(dep).is_empty())
}

/// The line of the task's command that comes first in the file.
///
/// When that command is a bare program such as node or powershell and one of
/// its args looks like a payload, the line of that arg instead. The search
/// starts at the task's label line, so the same command in an earlier task
/// isn't picked, and falls back to the whole file.
fn command_line(text: &str, task: &Object, label: &str) -> Option<usize> {
    let start = find_line(text, &format!("\"{label}\"")).unwrap_or(1);
    let lines = splitlines(text);
    let key = "\"command\"";
    let commands = task_commands(task);
    if commands.is_empty() {
        return None;
    }
    let mut found = Vec::new();
    for (command, args) in commands {
        let line =
            value_line(&lines, command, start, key).or_else(|| value_line(&lines, command, 1, key));
        if let Some(line) = line {
            found.push((line, args));
        }
    }
    let Some((line, args)) = found.into_iter().min() else {
        return find_line_from(text, key, start);
    };
    match args.into_iter().find(|arg| suspicious(arg)) {
        Some(arg) => value_line(&lines, arg, line, "").or(Some(line)),
        None => Some(line),
    }
}

/// The first line at or after `start` that holds the JSON string `value`.
fn value_line(lines: &[&str], value: &str, start: usize, key: &str) -> Option<usize> {
    let quoted = Value::from(value).to_string();
    let needle = head(&quoted, 40);
    let rest = lines.get(start - 1..)?;
    rest.iter()
        .position(|l| l.contains(needle) && l.contains(key))
        .map(|i| i + start)
}

fn vscode_settings(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let Some(doc) = pyjson::parse_jsonc(&text) else {
        return;
    };
    let mut settings = as_dict(Some(&doc));
    if path.ends_with(".code-workspace") {
        settings = as_dict(settings.get("settings"));
    }
    let mut flat = Vec::new();
    flatten(settings, "", &mut flat);
    for (key, value) in flat {
        let last = basename_of_key(&key);
        let target = if EXEC_SETTINGS.is_match(&key) {
            shipped_target(tree, path, value)
        } else {
            None
        };
        if let Some(target) = target {
            let message = format!(
                "{key} points at {target}, which the project ships; VS Code or an extension runs \
                 it when the folder opens"
            );
            out.push(
                Finding::new(Severity::Critical, "vscode-exec-setting", path, message)
                    .line(find_line(&text, &format!("\"{last}\"")))
                    .snippet(&format!("{key}: {}", py_str(value))),
            );
        } else if key.starts_with("terminal.integrated.env.")
            && LOADER_ENV.contains(&last.to_uppercase().as_str())
        {
            let message = format!(
                "sets {last} in every VS Code terminal, which loads code into the programs you \
                 run there"
            );
            out.push(
                Finding::new(Severity::Critical, "vscode-terminal-env", path, message)
                    .line(find_line(&text, &format!("\"{last}\"")))
                    .snippet(&format!("{last}={}", py_str(value))),
            );
        }
    }
}

fn basename_of_key(key: &str) -> &str {
    key.rsplit('.').next().unwrap_or(key)
}

/// The tree path a setting points at, if the project ships that file or folder.
///
/// A setting that points at a file the project doesn't ship (a .venv you
/// create yourself) runs nothing until you make it, so it isn't reported.
/// Targets under node_modules come from your own npm install.
fn shipped_target(tree: &dyn FileTree, settings_path: &str, value: &Value) -> Option<String> {
    let mut value = value.as_str()?.to_string();
    let workspace = parent(settings_path);
    let workspace = workspace.strip_suffix(".vscode/").unwrap_or(workspace);
    for var in ["${workspaceFolder}", "${workspaceRoot}"] {
        value = value.replace(&format!("{var}/"), "").replace(var, "");
    }
    let target = resolve(workspace, &value)?;
    if target.split('/').any(|p| p == "node_modules") {
        return None;
    }
    let inside = format!("{target}/");
    let shipped = tree.entries().contains_key(&target)
        || tree.entries().keys().any(|p| p.starts_with(&inside));
    shipped.then_some(target)
}

/// VS Code accepts both {"a.b": 1} and {"a": {"b": 1}}; list dotted keys for both.
fn flatten<'a>(obj: &'a Object, prefix: &str, out: &mut Vec<(String, &'a Value)>) {
    for (key, value) in obj {
        let dotted = format!("{prefix}{key}");
        match value {
            Value::Object(nested) => flatten(nested, &format!("{dotted}."), out),
            _ => out.push((dotted, value)),
        }
    }
}

fn devcontainer(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let Some(doc) = pyjson::parse_jsonc(&text) else {
        return;
    };
    let config = as_dict(Some(&doc));
    for (key, mut severity, place) in DEVCONTAINER_HOOKS {
        let Some(command) = command_text(config.get(key)) else {
            continue;
        };
        if suspicious(&command) {
            severity = Severity::Critical;
        }
        out.push(
            Finding::new(
                severity,
                "devcontainer-command",
                path,
                format!("{key} runs {place}"),
            )
            .line(find_line(&text, &format!("\"{key}\"")))
            .snippet(&command),
        );
    }
    for mount in as_list(config.get("mounts")) {
        let spec = command_text(Some(mount)).unwrap_or_default();
        let source = as_str(as_dict(Some(mount)).get("source")).unwrap_or("");
        if HOME_MOUNT.is_match(&spec) || HOME_MOUNT.is_match(&format!("source={source}")) {
            let message = "mounts your home folder into the container, so code inside can read \
                           your SSH keys, cloud credentials and browser data";
            out.push(
                Finding::new(Severity::Critical, "devcontainer-home-mount", path, message)
                    .line(find_line(&text, "source"))
                    .snippet(if spec.is_empty() { source } else { &spec }),
            );
        }
    }
}

fn idea(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    for (component, what) in IDEA_AUTORUN {
        if let Some(line) = find_line(&text, &format!("name=\"{component}\"")) {
            let message = format!("JetBrains IDEs read this as {what}");
            out.push(
                Finding::new(Severity::Critical, "jetbrains-autorun", path, message)
                    .line(line)
                    .snippet(splitlines(&text)[line - 1]),
            );
        }
    }
}
