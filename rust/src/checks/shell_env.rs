//! Files that run when you enter a folder or start its containers: direnv and
//! docker compose.
//!
//! YAML is read line by line. That covers the short (`- ~/.ssh:/root/.ssh`)
//! and long (`source: ~`) volume forms.

use indexmap::IndexMap;

use super::common::{basename, has_raw_ip_url, is_vendored, parent};
use super::reach::{project_roots, root_of};
use crate::finding::{Finding, Severity};
use crate::pystr::{partition, splitlines, strip};
use crate::re::{regex, regex_full, regex_match};
use crate::tree::{FileTree, read_text};

// ---- direnv

// A value with no command substitution, pipe or chaining. `$(pwd)` is allowed.
macro_rules! plain {
    () => {
        r#"("([^"`$\\]|\$\{?\w+\}?|\$\(pwd\))*"|'[^']*'|([^\s"'`$;|&<>()]|\$\{?\w+\}?|\$\(pwd\))*)"#
    };
}
regex_full!(
    DIRENV_SAFE,
    concat!(
        r"(use|layout|dotenv|dotenv_if_exists|source_env|source_env_if_exists|source_up|",
        r"source_up_if_exists|watch_file|watch_dir|PATH_add|path_add|MANPATH_add|strict_env|",
        r"unstrict_env|env_vars_required|log_status|log_error|unset)(\s+",
        plain!(),
        r")*\s*|(export\s+)?[A-Za-z_]\w*=",
        plain!(),
        r"\s*",
        // Env managers installed on your PATH, not shipped in the project.
        r#"|eval\s+"\$\((devbox|lorri|nix|mise|asdf|pyenv|rbenv|nodenv|goenv|conda|flox|fnm|"#,
        r#"direnv|devenv|pixi|rye|uv)\s[^"`;|&$()<>]*\)"\s*"#,
    )
);
// Fetching, decoding or a raw socket. Plain `eval "$(tool ...)"` is how devbox,
// lorri and others hook into direnv, so eval alone isn't enough.
regex!(
    ENVRC_BAD,
    concat!(
        r"\b(curl|wget|Invoke-WebRequest|iwr|irm)\b|base64|\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/|",
        r"\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|\bnc\s+-e\b|openssl\s+enc\b|\\x[0-9a-f]{2}",
    ),
    "i"
);

fn envrc(path: &str, text: &str) -> Vec<Finding> {
    let mut unusual = None;
    for (i, raw) in splitlines(text).into_iter().enumerate() {
        let line = strip(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if ENVRC_BAD.is_match(line) || has_raw_ip_url(line) {
            let message = "direnv runs this on cd once allowed, and it fetches, decodes or spawns \
                           something";
            return vec![
                Finding::new(Severity::Critical, "direnv-envrc", path, message)
                    .line(i + 1)
                    .snippet(line),
            ];
        }
        if unusual.is_none() && !DIRENV_SAFE.is_match(line) {
            unusual = Some((i + 1, line));
        }
    }
    let message = "direnv runs this as shell code every time you cd into the folder, once allowed";
    let finding = unusual.map(|(number, line)| {
        Finding::new(Severity::Warning, "direnv-envrc", path, message)
            .line(number)
            .snippet(line)
    });
    finding.into_iter().collect()
}

// ---- docker compose

regex_full!(COMPOSE_FILE, r"(docker-)?compose(\.[\w.-]+)?\.ya?ml", "i");
regex_match!(SHORT_VOLUME, r#"-\s*["']?(?P<spec>[^"'\s]+)"#);
regex_match!(LONG_SOURCE, r#"source:\s*["']?(?P<src>[^"'\s]+)"#);
regex!(
    HOME_VAR,
    r"\$\{(HOME|USERPROFILE)(:?-[^}]*)?\}|\$(HOME|USERPROFILE)\b|%USERPROFILE%"
);
regex_full!(
    HOME_DIR,
    r"(~|/(Users|home)/[^/]+|/root|[A-Za-z]:[/\\]Users[/\\][^/\\]+)(/(?P<rest>.*))?",
    "i"
);
regex_full!(
    SECRETS,
    concat!(
        r"\.ssh|\.aws|\.gnupg|\.kube|\.config|\.docker|\.azure|\.gcloud|\.netrc|\.npmrc|",
        r"\.git-credentials|Library",
    )
);
regex!(PRIVILEGED, r#"\Aprivileged:\s*["']?(true|yes)\b"#, "i");
regex_match!(PID_HOST, r#"pid:\s*["']?host\b"#);
regex!(TRAILING_COMMENT, r"\s+#.*$");

/// The host side of `host:container[:mode]`, keeping `${VAR:-default}` whole.
fn host_path(spec: &str) -> &str {
    let mut depth = 0;
    let has_drive = spec.starts_with(char::is_alphabetic);
    for (n, (i, c)) in spec.char_indices().enumerate() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            ':' if depth == 0 && !(n == 1 && has_drive) => return &spec[..i],
            _ => {}
        }
    }
    spec
}

/// Why mounting `src` from the host is dangerous, or None.
fn mount_risk(src: &str) -> Option<String> {
    let src = HOME_VAR.replace_all(src, "~").replace('\\', "/");
    let src = src.trim_end_matches('/');
    if src.is_empty() {
        return Some("mounts the host's root folder".into());
    }
    let home = HOME_DIR.captures(src)?;
    let rest = home.name("rest").map_or("", |m| m.as_str());
    if rest.is_empty() {
        return Some("mounts your home folder".into());
    }
    let first = partition(rest, "/").0;
    SECRETS
        .is_match(first)
        .then(|| format!("mounts ~/{first} from your home folder"))
}

fn compose(path: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, raw) in splitlines(text).into_iter().enumerate() {
        let line = TRAILING_COMMENT.replace_all(raw, "");
        let line = strip(&line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let long = LONG_SOURCE.captures(line).and_then(|m| m.name("src"));
        let short = SHORT_VOLUME.captures(line).and_then(|m| m.name("spec"));
        let src = long
            .map(|m| m.as_str())
            .or(short.map(|m| host_path(m.as_str())));
        let access = |message: &str| {
            Finding::new(Severity::Warning, "compose-host-access", path, message)
                .line(i + 1)
                .snippet(line)
        };
        if let Some(why) = src.and_then(mount_risk) {
            out.push(
                Finding::new(Severity::Critical, "compose-home-mount", path, why)
                    .line(i + 1)
                    .snippet(line),
            );
        } else if src.is_some_and(|src| src.ends_with("docker.sock")) {
            out.push(access(
                "mounts the Docker socket, which gives the container root on the host",
            ));
        }
        if PRIVILEGED.is_match(line) || PID_HOST.is_match(line) {
            out.push(access(
                "runs a container with access to the host's devices or processes",
            ));
        }
    }
    out
}

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let roots = project_roots(tree);
    let mut out = Vec::new();
    // Warnings for .envrc files below a project root, merged per project below.
    let mut nested: IndexMap<&str, Vec<Finding>> = IndexMap::new();
    for (path, entry) in tree.entries() {
        if !entry.is_file() || is_vendored(path) || format!("/{path}").contains("/.git/") {
            continue;
        }
        let name = basename(path);
        let is_envrc = name == ".envrc";
        if !is_envrc && !COMPOSE_FILE.is_match(name) {
            continue;
        }
        let Some(text) = read_text(tree, path) else {
            continue;
        };
        let findings = if is_envrc {
            envrc(path, &text)
        } else {
            compose(path, &text)
        };
        let root = root_of(&roots, path);
        for finding in findings {
            if is_envrc && finding.severity == Severity::Warning && parent(path) != root {
                nested.entry(root).or_default().push(finding);
            } else {
                out.push(finding);
            }
        }
    }
    // One warning per project for .envrc files in subfolders. Examples and
    // templates often hold several, and direnv runs each one only after
    // `direnv allow` in that folder.
    for mut findings in nested.into_values() {
        findings.sort_by(|a, b| a.path.cmp(&b.path));
        let count = findings.len();
        let mut first = findings.swap_remove(0);
        if count > 1 {
            first.message = format!(
                "{}. The project has {count} .envrc files in subfolders that do more than \
                 direnv's own setup, this one first",
                first.message
            );
        }
        out.push(first);
    }
    out
}
