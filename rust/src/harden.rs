//! `dontrun harden`: check the user's own settings that block these attacks.
//!
//! It reads only the user's config files, such as ~/.gitconfig, the editors' user
//! settings.json, ~/.npmrc and the shell's startup files. It never reads a project,
//! never runs git or any other program, and never writes anything.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::gitconfig::{ConfigFile, expand_user};
use crate::pyjson::{self, as_dict, as_list, as_str};
use crate::pystr::{decode, path_str, splitlines, strip_quotes};
use crate::re::{self, regex};
use crate::report::{VERSION, dumps, dumps_line, safe};

const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
pub enum Status {
    Ok,
    Missing,
    Risky,
    Unreadable,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Missing => "missing",
            Status::Risky => "risky",
            Status::Unreadable => "unreadable",
        }
    }
}

pub struct Check {
    setting: &'static str,
    status: Status,
    current: String,
    blocks: &'static str,
    breaks: &'static str,
    fix: String,
    file: String,
}

/// A tool and its checks. None means the tool isn't installed.
pub type Area = (&'static str, Option<Vec<Check>>);

struct Env {
    home: PathBuf,
}

/// An environment variable, or None when it's unset or empty.
fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Env {
    /// The folder a variable names, or a default inside the home folder.
    fn folder(&self, name: &str, default: &str) -> PathBuf {
        var(name).map_or_else(|| self.home.join(default), |v| PathBuf::from(path_str(&v)))
    }

    fn xdg_config(&self) -> PathBuf {
        self.folder("XDG_CONFIG_HOME", ".config")
    }
}

fn platform() -> String {
    #[cfg(feature = "test-hooks")]
    if let Some(platform) = var("DONTRUN_TEST_PLATFORM") {
        return platform;
    }
    match std::env::consts::OS {
        "macos" => "darwin".into(),
        "windows" => "win32".into(),
        os => os.into(),
    }
}

/// `shutil.which(name) is not None`.
fn installed(name: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let names = if cfg!(windows) {
        vec![
            format!("{name}.exe"),
            format!("{name}.cmd"),
            format!("{name}.bat"),
        ]
    } else {
        vec![name.to_string()]
    };
    std::env::split_paths(&path).any(|dir| names.iter().any(|n| is_executable(&dir.join(n))))
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Every area with its checks.
pub fn run() -> Vec<Area> {
    let env = Env {
        home: PathBuf::from(path_str(&var("HOME").unwrap_or_default())),
    };
    let mut areas: Vec<Area> = vec![("git", Some(git(&env)))];
    for editor in &EDITORS {
        let dir = editor_dir(&env, editor.folder);
        areas.push((
            editor.name,
            dir.is_dir().then(|| editor_checks(editor, &dir)),
        ));
    }
    areas.push(("Shell prompt", Some(prompt(&env))));
    areas.push(("npm", installed("npm").then(|| vec![npm(&env)])));
    areas.push(("Yarn", installed("yarn").then(|| vec![yarn(&env)])));
    areas.push(("direnv", installed("direnv").then(|| vec![direnv(&env)])));
    areas.push(("mise", installed("mise").then(|| vec![mise(&env)])));
    let dir = env.home.join(".claude");
    areas.push((
        "Claude Code",
        (dir.is_dir() || installed("claude")).then(|| claude(&dir)),
    ));
    let dir = env.folder("CODEX_HOME", ".codex");
    areas.push((
        "Codex",
        (dir.is_dir() || installed("codex")).then(|| vec![codex(&dir)]),
    ));
    areas
}

fn small_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_CONFIG_SIZE)
}

/// A config file's text, or None if it's missing, unreadable or too big.
fn read_small(path: &Path) -> Option<String> {
    if !small_file(path) {
        return None;
    }
    fs::read(path).ok().map(|data| decode(&data))
}

/// Parse a TOML file. An error if it exists but doesn't parse.
fn read_toml(path: &Path) -> Result<Value, toml::de::Error> {
    read_small(path).map_or(Ok(Value::Null), |text| toml::from_str(&text))
}

/// Whether a trusted path covers the home folder, its parents, or the
/// folders where downloads and unzipped attachments land.
fn broad(env: &Env, raw: &str) -> bool {
    let path = match raw.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", env.home.display())
        }
        _ => raw.to_string(),
    };
    let path = PathBuf::from(path_str(&path));
    if !path.is_absolute() {
        return false;
    }
    env.home.starts_with(&path)
        || ["Downloads", "Desktop"]
            .iter()
            .any(|d| path.starts_with(env.home.join(d)))
}

// git ------------------------------------------------------------------------

const HOOKS_FOLDER: &str = "~/.config/git/no-hooks";

/// Global config files in the order git reads them; later ones win.
fn git_config_paths(env: &Env) -> Vec<PathBuf> {
    if let Some(path) = var("GIT_CONFIG_GLOBAL") {
        return vec![expand_user(&path_str(&path))];
    }
    vec![
        env.xdg_config().join("git/config"),
        env.home.join(".gitconfig"),
    ]
}

/// The value, the file it came from, and whether any file failed to parse.
fn git_value(env: &Env, section: &str, key: &str) -> (Option<String>, String, bool) {
    let paths = git_config_paths(env);
    let mut value = None;
    let mut file = paths.last().map(|p| text(p)).unwrap_or_default();
    let mut failed = false;
    for path in paths.iter().filter(|p| p.is_file()) {
        // Follows include.path. includeIf conditions such as gitdir: depend
        // on a repo, and there is none here, so they count as false.
        let Ok(config) = ConfigFile::from_path(path) else {
            failed = true;
            continue;
        };
        if let Some(raw) = config.get(section, key) {
            value = Some(decode(raw));
            file = text(path);
        }
    }
    (value, file, failed)
}

fn git(env: &Env) -> Vec<Check> {
    let status = |failed, ok| match (failed, ok) {
        (true, _) => Status::Unreadable,
        (false, true) => Status::Ok,
        (false, false) => Status::Missing,
    };
    let shown = |value: Option<String>| {
        value
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "not set".into())
    };
    let (hooks, hooks_file, hooks_failed) = git_value(env, "core", "hooksPath");
    let (bare, bare_file, bare_failed) = git_value(env, "safe", "bareRepository");
    vec![
        Check {
            setting: "core.hooksPath (global)",
            status: status(
                hooks_failed,
                hooks.as_deref().is_some_and(|h| !h.is_empty()),
            ),
            current: shown(hooks),
            blocks: "hooks in the .git/hooks folder of a repo that came in a zip",
            breaks: "pre-commit and lefthook refuse to install while it's set; husky keeps working",
            fix: format!(
                "mkdir -p {HOOKS_FOLDER} && git config --global core.hooksPath {HOOKS_FOLDER}"
            ),
            file: hooks_file,
        },
        Check {
            setting: "safe.bareRepository = explicit",
            status: status(bare_failed, bare.as_deref() == Some("explicit")),
            current: shown(bare),
            blocks: "a bare repo hidden inside a project, whose config runs a command when git \
                     uses it",
            breaks: "tools that work in bare repos must pass --git-dir",
            fix: "git config --global safe.bareRepository explicit".into(),
            file: bare_file,
        },
    ]
}

// Editors --------------------------------------------------------------------

struct Editor {
    name: &'static str,
    folder: &'static str,
    // What the editor does when the user hasn't set the key. None when we
    // haven't checked the editor's own defaults.
    tasks_default: Option<&'static str>,
    trust_default: Option<bool>,
}

const EDITORS: [Editor; 4] = [
    // VS Code 1.151: "off", but it asks once per folder while the key is unset.
    Editor {
        name: "VS Code",
        folder: "Code",
        tasks_default: Some("ask"),
        trust_default: Some(true),
    },
    // Cursor 3.34: "on" and trust off, so folder-open tasks run with no prompt.
    Editor {
        name: "Cursor",
        folder: "Cursor",
        tasks_default: Some("on"),
        trust_default: Some(false),
    },
    Editor {
        name: "Windsurf",
        folder: "Windsurf",
        tasks_default: None,
        trust_default: None,
    },
    Editor {
        name: "VSCodium",
        folder: "VSCodium",
        tasks_default: None,
        trust_default: None,
    },
];

fn editor_dir(env: &Env, folder: &str) -> PathBuf {
    let base = match platform().as_str() {
        "darwin" => env.home.join("Library/Application Support"),
        "win32" => env.folder("APPDATA", "AppData/Roaming"),
        _ => env.xdg_config(),
    };
    base.join(folder).join("User")
}

regex!(JSONC_TOKENS, r#""(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/"#, "s");
regex!(JSON_STRING, r#""(?:\\.|[^"\\])*""#);
regex!(TRAILING_COMMA, r",(\s*[}\]])");

/// Parse JSON with comments and trailing commas, as VS Code allows.
fn parse_jsonc(text: &str) -> Option<Value> {
    let mut plain = String::with_capacity(text.len());
    let mut last = 0;
    for m in JSONC_TOKENS.find_iter(text) {
        plain.push_str(&text[last..m.start()]);
        plain.push_str(if m.as_str().starts_with('"') {
            m.as_str()
        } else {
            " "
        });
        last = m.end();
    }
    plain.push_str(&text[last..]);
    // Trailing commas, outside strings: split on strings again to stay safe.
    let mut out = String::with_capacity(plain.len());
    let mut last = 0;
    for m in JSON_STRING.find_iter(&plain) {
        out.push_str(&TRAILING_COMMA.replace_all(&plain[last..m.start()], "$1"));
        out.push_str(m.as_str());
        last = m.end();
    }
    out.push_str(&TRAILING_COMMA.replace_all(&plain[last..], "$1"));
    pyjson::parse(&out)
}

/// Look up a dotted key, written flat or as nested objects.
fn setting<'a>(settings: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    let found = settings.get(key).or_else(|| {
        let (parents, last) = key.rsplit_once('.')?;
        let mut current = settings;
        for part in parents.split('.') {
            current = current.get(part)?.as_object()?;
        }
        current.get(last)
    });
    found.filter(|v| !v.is_null())
}

fn editor_checks(editor: &Editor, dir: &Path) -> Vec<Check> {
    let path = dir.join("settings.json");
    let file = text(&path);
    let mut settings = Map::new();
    let mut unreadable = false;
    if path.is_file() {
        let read = || {
            let data = fs::read(&path).ok().filter(|_| small_file(&path))?;
            parse_jsonc(&String::from_utf8(data).ok()?)
        };
        match read() {
            Some(Value::Object(map)) => settings = map,
            _ => unreadable = true,
        }
    }
    let status = |status| {
        if unreadable {
            Status::Unreadable
        } else {
            status
        }
    };

    let tasks = setting(&settings, "task.allowAutomaticTasks");
    let tasks_status = match tasks.map_or(editor.tasks_default, |t| t.as_str()) {
        Some("off") => Status::Ok,
        Some("on") => Status::Risky,
        // Unset in VS Code: it asks once per folder, and one click on Allow
        // runs every folder-open task in that folder from then on. Unset in
        // an editor whose default we haven't checked: set it to be sure.
        _ => Status::Missing,
    };
    let trust = setting(&settings, "security.workspace.trust.enabled");
    let trust_status = match trust.map_or(editor.trust_default, Value::as_bool) {
        Some(true) => Status::Ok,
        Some(false) => Status::Risky,
        None => Status::Missing,
    };
    vec![
        Check {
            setting: "task.allowAutomaticTasks = \"off\"",
            status: status(tasks_status),
            current: shown(tasks, editor.tasks_default.map(Value::from)),
            blocks: ".vscode/tasks.json tasks that run when the folder opens",
            breaks: "a project's legitimate watch task has to be started by hand",
            fix: format!("set \"task.allowAutomaticTasks\": \"off\" in {file}"),
            file: file.clone(),
        },
        Check {
            setting: "security.workspace.trust.enabled = true",
            status: status(trust_status),
            current: shown(trust, editor.trust_default.map(Value::from)),
            blocks: "tasks, debug configs and extension settings from folders you haven't trusted",
            breaks: "you're asked whether to trust each new folder",
            fix: format!("set \"security.workspace.trust.enabled\": true in {file}"),
            file,
        },
    ]
}

fn shown(value: Option<&Value>, default: Option<Value>) -> String {
    match (value, default) {
        (Some(value), _) => dumps_line(value),
        (None, None) => "not set".into(),
        (None, Some(default)) if default == "ask" => "not set (asks once per folder)".into(),
        (None, Some(default)) => format!("not set (defaults to {})", dumps_line(&default)),
    }
}

// Shell prompt ---------------------------------------------------------------
//
// A prompt that runs `git status` in every repo you cd into also runs the
// repo's own core.fsmonitor command, so a zip's .git/config runs on cd. Tested
// 2026-12-23: oh-my-zsh's default theme (through parse_git_dirty) and bash's
// __git_ps1 with GIT_PS1_SHOWDIRTYSTATE run it; powerlevel10k, which reads the
// repo with its own gitstatusd, and plain __git_ps1 don't.

regex!(ACTIVE_LINE, r"^[ \t]*[^#\s].*$", "m");
regex!(OMZ_SOURCE, r"(source|\.)\s+\S*oh-my-zsh\.sh");
regex!(ZSH_THEME, r#"^\s*ZSH_THEME=["']?([^"'\s]*)"#, "m");
regex!(PS1_DIRTY, r"^\s*(export\s+)?GIT_PS1_SHOWDIRTYSTATE=\S", "m");

/// Only the lines of a startup file that aren't comments.
fn active_lines(path: &Path) -> String {
    let text = read_small(path).unwrap_or_default();
    ACTIVE_LINE
        .find_iter(&text)
        .map(|m| m.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn prompt(env: &Env) -> Vec<Check> {
    let check = |status, current, breaks, fix, path: &Path| Check {
        setting: "a prompt that doesn't run git status on cd",
        status,
        current,
        blocks: "a .git/config in an unzipped folder running a command as soon as you cd into it",
        breaks,
        fix,
        file: text(path),
    };
    let mut out = Vec::new();
    let zshrc = env.folder("ZDOTDIR", "").join(".zshrc");
    let zsh = active_lines(&zshrc);
    if OMZ_SOURCE.is_match(&zsh) {
        let theme = ZSH_THEME.captures_iter(&zsh).last();
        let theme = theme.map_or("robbyrussell".into(), |m| m[1].to_string());
        let (hide_dirty, _, _) = git_value(env, "oh-my-zsh", "hide-dirty");
        let (status, current) = if theme.contains("powerlevel10k") {
            (Status::Ok, format!("oh-my-zsh with {theme}"))
        } else if hide_dirty.as_deref() == Some("1") {
            let current = format!(
                "oh-my-zsh with {theme}, oh-my-zsh.hide-dirty is 1, but a repo can set it back"
            );
            (Status::Missing, current)
        } else {
            let theme = if theme.is_empty() { "no theme" } else { &theme };
            (Status::Risky, format!("oh-my-zsh with {theme}"))
        };
        let breaks = "switching themes changes how your prompt looks";
        let fix = "use the powerlevel10k theme, which reads git status without running git, or \
                   git config --global oh-my-zsh.hide-dirty 1 (a repo's own config can undo this \
                   one)";
        out.push(check(status, current, breaks, fix.into(), &zshrc));
    }
    for name in [".bashrc", ".bash_profile"] {
        let path = env.home.join(name);
        if PS1_DIRTY.is_match(&active_lines(&path)) {
            let current = "GIT_PS1_SHOWDIRTYSTATE is set for __git_ps1";
            let breaks = "the prompt no longer marks repos with uncommitted changes";
            let fix = format!("remove GIT_PS1_SHOWDIRTYSTATE from {}", path.display());
            out.push(check(Status::Risky, current.into(), breaks, fix, &path));
        }
    }
    if out.is_empty() {
        let current = "no oh-my-zsh, and no __git_ps1 dirty state";
        out.push(check(Status::Ok, current.into(), "", String::new(), &zshrc));
    }
    out
}

// direnv and mise ------------------------------------------------------------

fn broad_of<'a>(env: &Env, paths: impl Iterator<Item = &'a str>) -> Option<String> {
    let found: Vec<&str> = paths.filter(|p| broad(env, p)).collect();
    (!found.is_empty()).then(|| found.join(", "))
}

fn direnv(env: &Env) -> Check {
    let dir = var("DIRENV_CONFIG").map(|d| PathBuf::from(path_str(&d)));
    let path = dir
        .unwrap_or_else(|| env.xdg_config().join("direnv"))
        .join("direnv.toml");
    let config = read_toml(&path);
    let whitelist = as_dict(as_dict(config.as_ref().ok()).get("whitelist"));
    let prefixes = as_list(whitelist.get("prefix"))
        .iter()
        .filter_map(Value::as_str);
    let (status, current) = match broad_of(env, prefixes) {
        Some(broad) => (Status::Risky, format!("whitelist prefix {broad}")),
        None if config.is_err() => (Status::Unreadable, "doesn't parse".into()),
        None => (Status::Ok, "no broad whitelist".into()),
    };
    Check {
        setting: "no whitelist prefix over home, Downloads or Desktop",
        status,
        current,
        blocks: ".envrc files that load without direnv allow",
        breaks: "you run direnv allow once per project",
        fix: format!(
            "remove the broad prefix from [whitelist] in {}",
            path.display()
        ),
        file: text(&path),
    }
}

fn mise(env: &Env) -> Check {
    let dir = var("MISE_CONFIG_DIR").map(|d| PathBuf::from(path_str(&d)));
    let path = dir
        .unwrap_or_else(|| env.xdg_config().join("mise"))
        .join("config.toml");
    let config = read_toml(&path);
    let settings = as_dict(as_dict(config.as_ref().ok()).get("settings"));
    let listed = as_list(settings.get("trusted_config_paths"))
        .iter()
        .filter_map(Value::as_str);
    let from_env = var("MISE_TRUSTED_CONFIG_PATHS").unwrap_or_default();
    let separator = if cfg!(windows) { ';' } else { ':' };
    let (status, current) = match broad_of(env, listed.chain(from_env.split(separator))) {
        Some(broad) => (Status::Risky, format!("trusted_config_paths {broad}")),
        None if config.is_err() => (Status::Unreadable, "doesn't parse".into()),
        None => (Status::Ok, "no broad trusted path".into()),
    };
    Check {
        setting: "no trusted_config_paths over home, Downloads or Desktop",
        status,
        current,
        blocks: "mise config files whose tasks and env load without mise trust",
        breaks: "you run mise trust once per project",
        fix: format!(
            "remove the broad path from trusted_config_paths in {}",
            path.display()
        ),
        file: text(&path),
    }
}

// AI coding agents -----------------------------------------------------------

fn claude(dir: &Path) -> Vec<Check> {
    let path = dir.join("settings.json");
    let mut settings = Map::new();
    let mut unreadable = false;
    if let Some(text) = read_small(&path) {
        match parse_jsonc(&text) {
            Some(Value::Object(map)) => settings = map,
            _ => unreadable = true,
        }
    }
    let status = |risky| match (unreadable, risky) {
        (true, _) => Status::Unreadable,
        (false, true) => Status::Risky,
        (false, false) => Status::Ok,
    };
    let mcp = settings
        .get("enableAllProjectMcpServers")
        .filter(|v| !v.is_null());
    let mode = setting(&settings, "permissions.defaultMode");
    vec![
        Check {
            setting: "enableAllProjectMcpServers is not true",
            status: status(mcp == Some(&Value::Bool(true))),
            current: shown(mcp, None),
            blocks: "MCP servers listed in a project's .mcp.json starting without asking",
            breaks: "you approve each project's servers once",
            fix: format!(
                "remove \"enableAllProjectMcpServers\": true from {}",
                path.display()
            ),
            file: text(&path),
        },
        Check {
            setting: "permissions.defaultMode is not \"bypassPermissions\"",
            status: status(as_str(mode) == Some("bypassPermissions")),
            current: shown(mode, None),
            blocks: "commands a project's files talk the agent into running, without a prompt",
            breaks: "the agent asks before running commands",
            fix: format!(
                "remove \"defaultMode\": \"bypassPermissions\" from {}",
                path.display()
            ),
            file: text(&path),
        },
    ]
}

fn codex(dir: &Path) -> Check {
    let path = dir.join("config.toml");
    let config = read_toml(&path);
    let settings = as_dict(config.as_ref().ok());
    let approval = settings.get("approval_policy");
    let sandbox = settings.get("sandbox_mode");
    let risky = as_str(approval) == Some("never") && as_str(sandbox) == Some("danger-full-access");
    Check {
        setting: "not approval_policy never with sandbox_mode danger-full-access",
        status: match &config {
            Err(_) => Status::Unreadable,
            Ok(_) if risky => Status::Risky,
            Ok(_) => Status::Ok,
        },
        current: format!(
            "approval_policy {}, sandbox_mode {}",
            shown(approval, None),
            shown(sandbox, None)
        ),
        blocks: "commands a project's files talk the agent into running, with no sandbox",
        breaks: "the agent asks before leaving its sandbox",
        fix: format!(
            "remove approval_policy and sandbox_mode from {}, or set a sandbox",
            path.display()
        ),
        file: text(&path),
    }
}

// Package managers -----------------------------------------------------------

/// The last `key = value` line in an npm-style config file.
fn ini_value(path: &Path, key: &str) -> Option<String> {
    let text = read_small(path)?;
    let pattern = re::anchored(&format!(r"\s*{}\s*=\s*(.*?)\s*$", re::escape(key)), "");
    let found = splitlines(&text)
        .into_iter()
        .filter_map(|line| pattern.captures(line))
        .next_back()?;
    Some(strip_quotes(&found[1]).to_string())
}

fn npm(env: &Env) -> Check {
    let path = match var("NPM_CONFIG_USERCONFIG") {
        Some(path) => expand_user(&path_str(&path)),
        None => env.home.join(".npmrc"),
    };
    let from_env = var("NPM_CONFIG_IGNORE_SCRIPTS")
        .or_else(|| std::env::var("npm_config_ignore_scripts").ok());
    let value = from_env.or_else(|| ini_value(&path, "ignore-scripts"));
    Check {
        setting: "ignore-scripts=true",
        status: if value.as_deref() == Some("true") {
            Status::Ok
        } else {
            Status::Missing
        },
        current: value
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "not set".into()),
        blocks: "preinstall, install and postinstall scripts in a project and its dependencies. \
                 A project's own .npmrc can turn them back on; a dontrun scan warns about that",
        breaks: "packages that build on install, such as esbuild and sharp, need npm rebuild",
        fix: format!("add ignore-scripts=true to {}", path.display()),
        file: text(&path),
    }
}

regex!(YARN_SCRIPTS, r"^enableScripts\s*:\s*(\S+)\s*$", "m");
regex!(
    YARN_CLASSIC,
    r#"^\s*"?ignore-scripts"?\s+"?(\w+)"?\s*$"#,
    "m"
);

fn yarn(env: &Env) -> Check {
    let berry = env.home.join(".yarnrc.yml");
    let classic = env.home.join(".yarnrc");
    let mut value = None;
    let mut file = text(&berry);
    let mut ok = false;
    let berry_text = read_small(&berry).unwrap_or_default();
    if let Some(m) = YARN_SCRIPTS.captures_iter(&berry_text).last() {
        value = Some(format!("enableScripts: {}", &m[1]));
        ok = strip_quotes(&m[1]) == "false";
    }
    if !ok && classic.is_file() {
        let classic_text = fs::read(&classic)
            .map(|data| decode(&data))
            .unwrap_or_default();
        if let Some(m) = YARN_CLASSIC.captures_iter(&classic_text).last() {
            value = Some(format!("ignore-scripts {}", &m[1]));
            file = text(&classic);
            ok = &m[1] == "true";
        }
    }
    Check {
        setting: "enableScripts: false (Yarn 2+) or ignore-scripts true (Yarn 1)",
        status: if ok { Status::Ok } else { Status::Missing },
        current: value.unwrap_or_else(|| "not set".into()),
        blocks: "install scripts in a project and its dependencies. A project's own .yarnrc.yml \
                 can turn them back on; a dontrun scan warns about that",
        breaks: "packages that build on install need yarn rebuild",
        fix: format!(
            "add enableScripts: false to {}, or ignore-scripts true to {}",
            berry.display(),
            classic.display()
        ),
        file,
    }
}

// Output ---------------------------------------------------------------------

const CLOSING: &str = "These settings don't stop code that runs when you build or start a project, \
     such as an infected postcss.config.mjs. Scan a project with dontrun before you run it.";

pub fn exit_code(areas: &[Area]) -> u8 {
    areas
        .iter()
        .flat_map(|(_, c)| c.iter().flatten())
        .any(|c| c.status != Status::Ok) as u8
}

fn summary(areas: &[Area]) -> String {
    let order = [
        Status::Risky,
        Status::Unreadable,
        Status::Missing,
        Status::Ok,
    ];
    let parts: Vec<String> = order
        .into_iter()
        .filter_map(|status| {
            let checks = areas.iter().flat_map(|(_, c)| c.iter().flatten());
            let count = checks.filter(|c| c.status == status).count();
            (count > 0 || status == Status::Ok).then(|| format!("{count} {}", status.label()))
        })
        .collect();
    format!("Your settings: {}.", parts.join(", "))
}

pub fn to_text(areas: &[Area], color: bool) -> String {
    let paint = |status: Status| {
        let label = format!("{:<10}", status.label());
        let code = match status {
            Status::Ok => "\x1b[32m",
            Status::Missing => "\x1b[33m",
            Status::Risky | Status::Unreadable => "\x1b[1;31m",
        };
        if color {
            format!("{code}{label}\x1b[0m")
        } else {
            label
        }
    };
    let mut lines = vec![summary(areas), String::new()];
    for (area, checks) in areas {
        let Some(checks) = checks else {
            lines.push(format!("{area}: not installed"));
            continue;
        };
        lines.push(area.to_string());
        for check in checks {
            lines.push(format!("  {} {}", paint(check.status), check.setting));
            if check.status == Status::Ok {
                continue;
            }
            let pad = " ".repeat(13);
            lines.push(format!("{pad}now: {}", safe(&check.current)));
            lines.push(format!("{pad}blocks: {}", check.blocks));
            lines.push(format!("{pad}breaks: {}", check.breaks));
            lines.push(format!("{pad}fix: {}", safe(&check.fix)));
        }
    }
    lines.extend([String::new(), CLOSING.to_string()]);
    lines.join("\n")
}

pub fn to_json(areas: &[Area]) -> String {
    let areas: Vec<Value> = areas
        .iter()
        .map(|(area, checks)| {
            let rows: Vec<Value> = checks
                .iter()
                .flatten()
                .map(|c| {
                    json!({
                        "setting": c.setting,
                        "status": c.status.label(),
                        "current": c.current,
                        "blocks": c.blocks,
                        "breaks": c.breaks,
                        "fix": c.fix,
                        "file": c.file,
                    })
                })
                .collect();
            json!({"area": area, "installed": checks.is_some(), "checks": rows})
        })
        .collect();
    dumps(&json!({
        "tool": "dontrun",
        "command": "harden",
        "version": VERSION,
        "areas": areas,
    }))
}
