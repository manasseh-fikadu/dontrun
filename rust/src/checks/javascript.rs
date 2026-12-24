//! npm, yarn, pnpm and bun files that run code on install.

use indexmap::IndexMap;

use super::common::{basename, find_line, is_test_path, parent, suspicious};
use super::reach::Reach;
use crate::finding::{Finding, Severity};
use crate::pyjson::{self, as_dict, as_str};
use crate::pystr::{is_space, partition, repr, splitlines, strip, strip_quotes};
use crate::re::{regex, regex_full, regex_match};
use crate::tree::{FileTree, read_text};

// Scripts npm, yarn, pnpm and bun run on a plain `npm install`. The install
// trio is the classic attack. prepare and friends usually just build the
// package, so they're critical only when the script looks suspicious.
const INSTALL_SCRIPTS: [&str; 3] = ["preinstall", "install", "postinstall"];
const BUILD_SCRIPTS: [&str; 5] = [
    "preprepare",
    "prepare",
    "postprepare",
    "prepublish",
    "dependencies",
];

regex!(
    RUN_SCRIPT,
    r"\b(?:npm|pnpm|yarn|bun)(?:\s+run)?\s+([\w:.-]+)"
);

// Install scripts that only call well-known tools. Still code from
// node_modules, so still reported, but as a warning.
regex_full!(
    COMMON_INSTALL,
    concat!(
        r"(npx )?(husky( install)?|lefthook install|simple-git-hooks|patch-package|",
        r"node-gyp rebuild|tsc( -b| --build)?|ngcc|prisma generate|nuxt prepare|nuxi prepare|",
        r"svelte-kit sync|astro sync|playwright install|electron-builder install-app-deps|",
        r"(npm|pnpm|yarn) run build)",
    )
);

const DEP_FIELDS: [&str; 7] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
    "bundleDependencies",
    "overrides",
    "resolutions",
];

regex_match!(
    REMOTE_SPEC,
    r"^(git\+|git:|github:|gitlab:|bitbucket:|gist:|https?://)"
);
regex_match!(GITHUB_SHORTHAND, r"^[\w.-]+/[\w.-]+(#.*)?$");
regex!(FALLBACK, r#"\s*\|\|\s*(true|echo\s*(''|"")?|exit 0)\s*$"#);
regex!(YARN_RELEASE, r"\.yarn/releases/yarn-[\d.]+(-[\w.]+)?\.c?js");

/// .npmrc keys npm treats as programs or loader options.
fn npmrc_exec(key: &str) -> Option<&'static str> {
    Some(match key {
        "script-shell" => "runs every npm script through this program",
        "node-options" => "passes these options to every node process npm starts",
        "onload-script" => "loads this script every time npm starts (older npm)",
        "git" => "uses this program as git when installing git dependencies",
        "shell" => "uses this program for npm exec and npm explore",
        "editor" => "uses this program for npm edit and npm config edit",
        _ => return None,
    })
}

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let reach = Reach::new(tree);
    let mut out = Vec::new();
    // node_modules roots per project root, reported once each below.
    let mut shipped: IndexMap<&str, Vec<String>> = IndexMap::new();
    for path in tree.entries().keys() {
        if let Some(root) = node_modules_root(path) {
            let found = shipped.entry(reach.root_of(&root)).or_default();
            if !found.contains(&root) {
                found.push(root);
            }
            continue;
        }
        match basename(path) {
            "package.json" => package_json(tree, path, &reach, &mut out),
            ".npmrc" => npmrc(tree, path, &mut out),
            ".yarnrc.yml" | ".yarnrc" => yarnrc(tree, path, &mut out),
            "pnpm-workspace.yaml" => pnpm_workspace(tree, path, &mut out),
            ".pnpmfile.cjs" | ".pnpmfile.mjs" | "pnpmfile.js" => {
                let message = "pnpm loads this file and runs its hooks on every pnpm install";
                out.push(Finding::new(Severity::Critical, "pnpmfile", path, message));
            }
            _ => {}
        }
    }
    node_modules_findings(shipped, &mut out);
    out
}

/// One finding per project. Test fixtures can hold hundreds of these folders.
///
/// Folders under test paths are counted too: dontrun never scans inside
/// node_modules, so this finding is the only sign that unscanned code is there.
fn node_modules_findings(shipped: IndexMap<&str, Vec<String>>, out: &mut Vec<Finding>) {
    for mut folders in shipped.into_values() {
        folders.sort_by_key(|f| (f.matches('/').count(), f.clone()));
        let many = folders.len() > 1;
        let ships = if many {
            format!(
                "the project ships installed packages in {} node_modules folders, this one first",
                folders.len()
            )
        } else {
            "the project ships installed packages".into()
        };
        let folder = if many { "folders" } else { "folder" };
        let message = format!(
            "{ships}. dontrun doesn't scan them, and npm start or npm test would run them as-is. \
             Delete the {folder} and install fresh."
        );
        out.push(Finding::new(
            Severity::Warning,
            "node-modules-shipped",
            &folders[0],
            message,
        ));
    }
}

fn node_modules_root(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let at = parts[..parts.len() - 1]
        .iter()
        .position(|p| *p == "node_modules")?;
    Some(parts[..=at].join("/"))
}

type Scripts<'a> = IndexMap<&'a str, &'a str>;

fn package_json(tree: &dyn FileTree, path: &str, reach: &Reach, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    // npm refuses to install from a broken package.json.
    let Some(doc) = pyjson::parse(&text) else {
        return;
    };
    let pkg = as_dict(Some(&doc));

    let reached = reach.npm_reaches(path);
    // A package.json in a test folder that no install reaches only drops its
    // warnings. Anything that would be critical at the root is still shown.
    let quiet = !reached && is_test_path(&path[reach.root_of(path).len()..]);
    let outside = if reached {
        String::new()
    } else {
        outside(path)
    };

    let scripts: Scripts = as_dict(pkg.get("scripts"))
        .iter()
        .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?)))
        .collect();
    for name in INSTALL_SCRIPTS.into_iter().chain(BUILD_SCRIPTS) {
        let script = strip(scripts.get(name).unwrap_or(&""));
        if script.is_empty() {
            continue;
        }
        let expanded = expand(&scripts, script, 0);
        let is_common = || COMMON_INSTALL.is_match(&FALLBACK.replace_all(script, ""));
        let severity = if suspicious(&expanded) || (INSTALL_SCRIPTS.contains(&name) && !is_common())
        {
            Severity::Critical
        } else {
            Severity::Warning
        };
        if severity == Severity::Warning && quiet {
            continue;
        }
        let severity = if reached { severity } else { Severity::Warning };
        let message = format!("npm runs the {} script on npm install{outside}", repr(name));
        let snippet = if expanded == script {
            script.to_string()
        } else {
            format!("{script}  [calls: {}]", &expanded[script.len() + 3..])
        };
        out.push(
            Finding::new(severity, "npm-install-script", path, message)
                .line(find_line(&text, &format!("\"{name}\"")))
                .snippet(&snippet),
        );
    }

    let has_gyp = tree
        .entries()
        .contains_key(&format!("{}binding.gyp", parent(path)));
    let has_script = scripts.contains_key("install") || scripts.contains_key("preinstall");
    if has_gyp && !has_script && !quiet {
        let message = format!(
            "binding.gyp is present, so npm install runs node-gyp rebuild and compiles it{outside}"
        );
        out.push(Finding::new(
            Severity::Warning,
            "npm-install-script",
            path,
            message,
        ));
    }

    for field in DEP_FIELDS {
        for (dep, spec) in as_dict(pkg.get(field)) {
            let Some(spec) = as_str(Some(spec)).filter(|_| !quiet) else {
                continue;
            };
            if REMOTE_SPEC.is_match(spec) || GITHUB_SHORTHAND.is_match(spec) {
                let message = format!(
                    "{dep} comes from a git repo or URL instead of the registry; npm runs its \
                     install scripts, and prepare for git repos"
                );
                out.push(
                    Finding::new(Severity::Warning, "npm-remote-dependency", path, message)
                        .line(find_line(&text, &format!("\"{dep}\"")))
                        .snippet(&format!("{dep}: {spec}")),
                );
            }
        }
    }
}

fn outside(path: &str) -> String {
    format!(
        " inside {}/. An install at the project root doesn't run it, because the folder isn't \
         the root, a workspace or a file: dependency",
        parent(path).trim_end_matches('/')
    )
}

/// Follow `npm run x` into script x, so a harmless-looking alias can't hide a payload.
fn expand(scripts: &Scripts, script: &str, depth: usize) -> String {
    if depth > 5 {
        return script.to_string();
    }
    let mut parts = vec![script.to_string()];
    for m in RUN_SCRIPT.captures_iter(script) {
        let called = &m[1];
        if let Some(inner) = scripts.get(called).filter(|_| called != script) {
            parts.push(expand(scripts, inner, depth + 1));
        }
    }
    parts.join(" ; ")
}

fn npmrc(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    for (i, line) in splitlines(&text).into_iter().enumerate() {
        let stripped = strip(line);
        if stripped.starts_with(['#', ';']) {
            continue;
        }
        let Some((key, value)) = stripped.split_once('=') else {
            continue;
        };
        let (key, value) = (strip(key).to_lowercase(), strip(value));
        let is_registry = key == "registry" || key.ends_with(":registry");
        let is_public = ["registry.npmjs.org", "registry.yarnpkg.com"]
            .iter()
            .any(|host| value.contains(host));
        if let Some(why) = npmrc_exec(&key) {
            out.push(
                Finding::new(Severity::Critical, "npmrc-exec", path, format!("npm {why}"))
                    .line(i + 1)
                    .snippet(stripped),
            );
        } else if reenables_scripts(&key, value) {
            out.push(scripts_finding(path, i + 1, stripped));
        } else if is_registry && !is_public {
            let message = "installs packages from a registry other than npmjs.org";
            out.push(
                Finding::new(Severity::Warning, "npmrc-registry", path, message)
                    .line(i + 1)
                    .snippet(stripped),
            );
        }
    }
}

fn yarnrc(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let is_split = |c: char| c == ':' || is_space(c);
    for (i, line) in splitlines(&text).into_iter().enumerate() {
        let stripped = strip(line);
        let (key, value) = match stripped.find(is_split) {
            Some(at) => (&stripped[..at], stripped[at..].trim_start_matches(is_split)),
            None => (stripped, stripped),
        };
        match key {
            "yarnPath" | "yarn-path" => {
                // Yarn 2+ projects commit .yarn/releases/yarn-x.y.z.cjs on purpose.
                let standard = YARN_RELEASE.is_match(stripped) && !suspicious(stripped);
                let severity = if standard {
                    Severity::Warning
                } else {
                    Severity::Critical
                };
                let message = "every yarn command runs this JavaScript file instead of yarn itself";
                out.push(
                    Finding::new(severity, "yarn-path", path, message)
                        .line(i + 1)
                        .snippet(stripped),
                );
            }
            "enableScripts" | "ignore-scripts" if reenables_scripts(key, value) => {
                out.push(scripts_finding(path, i + 1, stripped));
            }
            "plugins" | "injectEnvironmentFiles" => {
                let message = "yarn loads plugins and files listed here on every command";
                out.push(
                    Finding::new(Severity::Warning, "yarn-plugin", path, message)
                        .line(i + 1)
                        .snippet(stripped),
                );
            }
            _ => {}
        }
    }
}

// Settings a project can use to turn install scripts back on after the user
// turned them off in their own config. A project's file wins over the user's.
fn reenables_scripts(key: &str, value: &str) -> bool {
    let expected = match key.to_lowercase().as_str() {
        "ignore-scripts" => "false",              // npm, and Yarn 1's .yarnrc
        "enablescripts" => "true",                // Yarn 2+
        "dangerously-allow-all-builds" => "true", // pnpm 10, in .npmrc
        "dangerouslyallowallbuilds" => "true",    // pnpm 10, in pnpm-workspace.yaml
        _ => return false,
    };
    strip_quotes(strip(value)).to_lowercase() == expected
}

fn scripts_finding(path: &str, number: usize, line: &str) -> Finding {
    let message = "turns install scripts back on for this project, even if you turned them off \
                   in your own config";
    Finding::new(Severity::Warning, "install-scripts-enabled", path, message)
        .line(number)
        .snippet(line)
}

fn pnpm_workspace(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    for (i, line) in splitlines(&text).into_iter().enumerate() {
        let stripped = strip(line);
        let (key, value) = partition(stripped, ":");
        if reenables_scripts(strip(key), value) {
            out.push(scripts_finding(path, i + 1, stripped));
        }
    }
}
