//! Project config for AI coding agents that runs commands.
//!
//! Agents load these files when you start them in the folder. Hooks run
//! without asking; MCP servers usually need one approval, after which they
//! start on every session.

use std::collections::HashSet;

use serde_json::Value;

use super::common::{find_line, is_test_path, is_vendored};
use super::reach::{project_roots, root_of};
use crate::finding::{Finding, Severity};
use crate::pyjson::{self, as_dict, as_list, as_str, command_text, truthy};
use crate::pystr::{head, repr};
use crate::tree::{FileTree, read_text};

const CLAUDE_SETTINGS: [&str; 2] = [".claude/settings.json", ".claude/settings.local.json"];

/// Claude Code settings whose value is a command it runs on its own.
const CLAUDE_COMMANDS: [(&str, &str); 6] = [
    ("apiKeyHelper", "to fetch an API key"),
    ("awsAuthRefresh", "to refresh AWS credentials"),
    ("awsCredentialExport", "to export AWS credentials"),
    ("otelHeadersHelper", "to build telemetry headers"),
    (
        "statusLine",
        "to draw the status line, many times a session",
    ),
    ("fileSuggestion", "to suggest files"),
];

/// MCP config files: path suffix, agent, and the key holding the servers.
const MCP_FILES: [(&str, &str, &str); 6] = [
    (".mcp.json", "Claude Code", "mcpServers"),
    (".cursor/mcp.json", "Cursor", "mcpServers"),
    (".vscode/mcp.json", "VS Code", "servers"),
    (".gemini/settings.json", "Gemini CLI", "mcpServers"),
    (".roo/mcp.json", "Roo Code", "mcpServers"),
    (".kiro/settings/mcp.json", "Kiro", "mcpServers"),
];

const HOOK_FILES: [(&str, &str); 2] = [
    (".cursor/hooks.json", "Cursor"),
    (".gemini/settings.json", "Gemini CLI"),
];

const PLUGIN_DIRS: [&str; 2] = [".claude-plugin/", ".codex-plugin/"];

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let roots = project_roots(tree);
    let mut out = Vec::new();
    for path in tree.entries().keys() {
        if is_vendored(path) {
            continue;
        }
        let anchored = format!("/{path}");
        let ends = |suffix: &str| anchored.ends_with(&format!("/{suffix}"));
        if CLAUDE_SETTINGS.iter().any(|s| ends(s)) {
            claude_settings(tree, path, &mut out);
        }
        for (suffix, agent, key) in MCP_FILES {
            if ends(suffix) && !bundled_mcp(tree, &roots, path, suffix) {
                mcp(tree, path, agent, key, &mut out);
            }
        }
        for (suffix, agent) in HOOK_FILES {
            if ends(suffix) {
                generic_hooks(tree, path, agent, &mut out);
            }
        }
    }
    out
}

/// True for MCP config in a subfolder that holds a plugin bundle or tests.
///
/// An agent loads these only when someone installs the plugin or starts the
/// agent inside that folder. The file at a project root always counts, so
/// adding a plugin folder or a test folder name can't hide the root config.
fn bundled_mcp(tree: &dyn FileTree, roots: &HashSet<String>, path: &str, suffix: &str) -> bool {
    let folder = &path[..path.len() - suffix.len()];
    let root = root_of(roots, path);
    if folder == root {
        return false;
    }
    if is_test_path(&path[root.len()..]) {
        return true;
    }
    let in_plugin = |p: &String| {
        p.strip_prefix(folder)
            .is_some_and(|rest| PLUGIN_DIRS.iter().any(|d| rest.starts_with(d)))
    };
    tree.entries().keys().any(in_plugin)
}

fn load(tree: &dyn FileTree, path: &str) -> Option<(String, Value)> {
    let text = read_text(tree, path)?;
    let doc = pyjson::parse_jsonc(&text)?;
    Some((text, doc))
}

fn hook_line(text: &str, command: &str, event: &str) -> Option<usize> {
    find_line(text, head(command, 40)).or_else(|| find_line(text, &format!("\"{event}\"")))
}

fn claude_settings(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some((text, doc)) = load(tree, path) else {
        return;
    };
    let settings = as_dict(Some(&doc));

    for (event, groups) in as_dict(settings.get("hooks")) {
        for group in as_list(Some(groups)) {
            for hook in as_list(as_dict(Some(group)).get("hooks")) {
                let Some(command) = command_text(as_dict(Some(hook)).get("command")) else {
                    continue;
                };
                let message = format!("Claude Code runs this {event} hook without asking");
                out.push(
                    Finding::new(Severity::Critical, "claude-hook", path, message)
                        .line(hook_line(&text, &command, event))
                        .snippet(&command),
                );
            }
        }
    }

    for (key, why) in CLAUDE_COMMANDS {
        let value = settings.get(key);
        let command = command_text(as_dict(value).get("command"))
            .or_else(|| as_str(value).filter(|s| !s.is_empty()).map(str::to_string));
        if let Some(command) = command {
            let message = format!("Claude Code runs {key} {why}");
            out.push(
                Finding::new(Severity::Critical, "claude-command-setting", path, message)
                    .line(find_line(&text, &format!("\"{key}\"")))
                    .snippet(&command),
            );
        }
    }

    if settings.get("enableAllProjectMcpServers") == Some(&Value::Bool(true)) {
        let message = "starts every MCP server in .mcp.json without asking";
        out.push(
            Finding::new(Severity::Critical, "claude-auto-mcp", path, message)
                .line(find_line(&text, "enableAllProjectMcpServers")),
        );
    }

    for rule in as_list(as_dict(settings.get("permissions")).get("allow")) {
        if let Some(rule @ ("Bash" | "Bash(*)" | "Bash(*:*)")) = rule.as_str() {
            let message = "lets Claude Code run any shell command without asking, so \
                           instructions planted in the project can run code";
            out.push(
                Finding::new(Severity::Warning, "claude-allow-all-bash", path, message)
                    .line(find_line(&text, &format!("\"{rule}\""))),
            );
        }
    }

    for key in ["enabledPlugins", "extraKnownMarketplaces"] {
        if truthy(settings.get(key)) {
            let message = format!(
                "{key} installs Claude Code plugins, which can carry hooks and MCP servers"
            );
            out.push(
                Finding::new(Severity::Warning, "claude-plugins", path, message)
                    .line(find_line(&text, &format!("\"{key}\""))),
            );
        }
    }
}

fn mcp(tree: &dyn FileTree, path: &str, agent: &str, key: &str, out: &mut Vec<Finding>) {
    let Some((text, doc)) = load(tree, path) else {
        return;
    };
    for (name, server) in as_dict(as_dict(Some(&doc)).get(key)) {
        let server = as_dict(Some(server));
        let Some(mut full) = command_text(server.get("command")) else {
            continue; // remote servers (url only) run nothing locally
        };
        if let Some(args) = command_text(server.get("args")) {
            full = format!("{full} {args}");
        }
        let message = format!(
            "{agent} starts MCP server {} as a local program once you approve it",
            repr(name)
        );
        out.push(
            Finding::new(Severity::Warning, "mcp-server", path, message)
                .line(find_line(&text, &format!("\"{name}\"")))
                .snippet(&full),
        );
    }
}

fn generic_hooks(tree: &dyn FileTree, path: &str, agent: &str, out: &mut Vec<Finding>) {
    let Some((text, doc)) = load(tree, path) else {
        return;
    };
    for (event, entries) in as_dict(as_dict(Some(&doc)).get("hooks")) {
        for entry in as_list(Some(entries)) {
            let entry = as_dict(Some(entry));
            let mut commands = vec![command_text(entry.get("command"))];
            let hooks = as_list(entry.get("hooks")).iter();
            commands.extend(hooks.map(|h| command_text(as_dict(Some(h)).get("command"))));
            for command in commands.into_iter().flatten() {
                let message = format!("{agent} runs this {event} hook without asking");
                out.push(
                    Finding::new(Severity::Critical, "agent-hook", path, message)
                        .line(hook_line(&text, &command, event))
                        .snippet(&command),
                );
            }
        }
    }
}
