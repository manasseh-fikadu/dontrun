//! Python files and settings that run code on install, test or interpreter start.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::common::{
    basename, find_line, has_raw_ip_url, is_vendored, parent, py_suspicious, py_suspicious_calls,
};
use super::reach::Reach;
use crate::finding::{Finding, Severity, make_snippet};
use crate::pyast::builder_cmdclass;
use crate::pyjson::{as_dict, as_list, as_str, py_str};
use crate::pystr::{head, lstrip, partition, repr, split, splitlines, strip};
use crate::re::{self, Re, regex, regex_full, regex_match};
use crate::tree::{FileTree, read_text};

const KNOWN_BACKENDS: [&str; 17] = [
    "setuptools.build_meta",
    "setuptools.build_meta:__legacy__",
    "hatchling.build",
    "poetry.core.masonry.api",
    "poetry.masonry.api",
    "flit_core.buildapi",
    "flit.buildapi",
    "pdm.backend",
    "pdm.pep517.api",
    "maturin",
    "scikit_build_core.build",
    "mesonpy",
    "uv_build",
    "sipbuild.api",
    "whey",
    "enscons.api",
    "pbr.build",
];

const PYPI_HOSTS: [&str; 3] = ["pypi.org", "files.pythonhosted.org", "pypi.python.org"];

regex_full!(
    REQUIREMENTS,
    r"(.*requirements.*|constraints.*)\.(txt|in)|requirements/.+\.(txt|in)"
);
regex_match!(
    INDEX_OPTION,
    r"^(-i|--index-url|--extra-index-url|-f|--find-links)[\s=]+(\S+)"
);
regex!(
    SOURCE_REQ,
    r"^(-e\s|--editable\s|git\+|hg\+|svn\+|bzr\+|https?://|file:|\.{0,2}/)|\s@\s"
);

pub fn check(tree: &dyn FileTree) -> Vec<Finding> {
    let reach = Reach::new(tree);
    let mut out = Vec::new();
    for path in tree.entries().keys() {
        let name = basename(path);
        if name.ends_with(".pth") {
            pth(tree, path, &mut out);
            continue;
        }
        if matches!(name, "sitecustomize.py" | "usercustomize.py") {
            out.push(startup_module(path));
            continue;
        }
        if is_vendored(path) {
            continue;
        }
        let last_two = path
            .rmatch_indices('/')
            .nth(1)
            .map_or(path.as_str(), |(i, _)| &path[i + 1..]);
        match name {
            "setup.py" => outside(&reach, path, setup_py(tree, path), &mut out),
            "conftest.py" => conftest(tree, path, &mut out),
            "pyproject.toml" => outside(&reach, path, pyproject(tree, path), &mut out),
            _ if REQUIREMENTS.is_match(name) || REQUIREMENTS.is_match(last_two) => {
                requirements(tree, path, &mut out);
            }
            "Pipfile" => pipfile(tree, path, &mut out),
            _ => {}
        }
    }
    out
}

/// Rules for code that pip runs when it builds a project. Outside a project
/// root they run only when someone installs inside that folder.
const BUILD_RULES: [&str; 5] = [
    "setup-py",
    "pyproject-local-backend",
    "hatch-build-hook",
    "poetry-build-script",
    "pdm-build-hook",
];

/// Lower build-code findings in folders a project install doesn't reach.
fn outside(reach: &Reach, path: &str, findings: Vec<Finding>, out: &mut Vec<Finding>) {
    let reached = reach.pip_reaches(path);
    for mut f in findings {
        if !reached && BUILD_RULES.contains(&f.rule_id) && f.severity == Severity::Critical {
            f.severity = Severity::Warning;
            f.message = format!(
                "{}, when someone installs inside {}. An install at the project root doesn't run \
                 it",
                f.message,
                parent(path)
            );
        }
        out.push(f);
    }
}

// Functions that run a command, by module. PY_SUSPICIOUS catches them as
// `subprocess.run(` or `os.system(`. These lists catch them after
// `from subprocess import run`, `from os import *` or an alias.
const SUBPROCESS_RUNNERS: [&str; 7] = [
    "run",
    "call",
    "Popen",
    "check_call",
    "check_output",
    "getoutput",
    "getstatusoutput",
];
const OS_RUNNERS: [&str; 21] = [
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "posix_spawn",
    "posix_spawnp",
    "startfile",
];

fn runners(module: &str) -> &'static [&'static str] {
    match module {
        "subprocess" => &SUBPROCESS_RUNNERS,
        "os" => &OS_RUNNERS,
        _ => &[],
    }
}

regex!(
    FROM_IMPORT,
    r"^[ \t]*from[ \t]+(subprocess|os)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^#\n]*))",
    "m"
);
regex!(MODULE_IMPORT, r"^[ \t]*import[ \t]+([^#\n]+)", "m");

/// A pattern for calls to command runners under the names this file imports them as.
fn runner_calls(text: &str) -> Option<Re> {
    let mut names = BTreeSet::new();
    for m in FROM_IMPORT.captures_iter(text) {
        let known = runners(&m[1]);
        let listed = m.get(2).map(|g| g.as_str()).filter(|s| !s.is_empty());
        let listed = listed.or(m.get(3).map(|g| g.as_str())).unwrap_or("");
        for part in listed.split(',') {
            match split(part)[..] {
                ["*", ..] => names.extend(known.iter().map(|f| f.to_string())),
                [name, "as", alias] if known.contains(&name) => {
                    names.insert(alias.to_string());
                }
                [name, ..] if known.contains(&name) => {
                    names.insert(name.to_string());
                }
                _ => {}
            }
        }
    }
    for m in MODULE_IMPORT.captures_iter(text) {
        for part in m[1].split(',') {
            if let [module, "as", alias] = split(part)[..] {
                names.extend(runners(module).iter().map(|f| format!("{alias}.{f}")));
            }
        }
    }
    if names.is_empty() {
        return None;
    }
    let mut names: Vec<String> = names.into_iter().collect();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let alternatives = names
        .iter()
        .map(|n| re::escape(n))
        .collect::<Vec<_>>()
        .join("|");
    Some(re::compile(
        &format!(r"(?<![\w.])(?<!def )({alternatives})\s*\("),
        "",
    ))
}

fn suspicious_line(text: &str) -> Option<(usize, String)> {
    let runners = runner_calls(text);
    for (i, line) in splitlines(text).into_iter().enumerate() {
        if lstrip(line).starts_with('#') {
            continue;
        }
        if py_suspicious(line) || runners.as_ref().is_some_and(|r| r.is_match(line)) {
            return Some((i + 1, make_snippet(line)));
        }
    }
    None
}

fn setup_py(tree: &dyn FileTree, path: &str) -> Vec<Finding> {
    let Some(text) = read_text(tree, path) else {
        return Vec::new();
    };
    let hit = suspicious_line(&text);
    let cmdclass = find_line(&text, "cmdclass");
    let finding = if let Some((line, snippet)) = hit {
        let message = "pip install runs setup.py, and this line runs a command, fetches, or \
                       decodes hidden code";
        Finding::new(Severity::Critical, "setup-py", path, message)
            .line(line)
            .snippet(&snippet)
    } else if let Some(line) = cmdclass {
        let (severity, message) = match builder_cmdclass(&text) {
            Some(builder) => (
                Severity::Warning,
                format!("setup.py replaces build commands with {builder} (cmdclass)"),
            ),
            None => (
                Severity::Critical,
                "setup.py replaces install or build commands with its own code (cmdclass)".into(),
            ),
        };
        Finding::new(severity, "setup-py", path, message)
            .line(line)
            .snippet(splitlines(&text)[line - 1])
    } else {
        let message = "pip install runs this file as Python";
        Finding::new(Severity::Warning, "setup-py", path, message)
    };
    vec![finding]
}

fn conftest(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    if let Some((line, snippet)) = suspicious_line(&text) {
        let message = "pytest imports conftest.py before any test runs, and this line runs a \
                       command, fetches, or decodes hidden code";
        out.push(
            Finding::new(Severity::Critical, "conftest", path, message)
                .line(line)
                .snippet(&snippet),
        );
    }
}

const VENV_DIRS: [&str; 4] = ["venv", ".venv", ".tox", ".nox"];

fn is_site(part: &str) -> bool {
    matches!(part, "site-packages" | "dist-packages")
}

fn in_site(path: &str) -> bool {
    super::common::folders(path).any(is_site)
}

fn pth(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let in_site = in_site(path);
    let venv = venv_root(tree, path);
    for (i, line) in splitlines(&text).into_iter().enumerate() {
        if !line.starts_with("import ") && !line.starts_with("import\t") {
            continue;
        }
        // setuptools writes namespace-package lines that call __import__, so
        // only other calls count as running something.
        let runs = py_suspicious_calls(line).any(|call| call != "__import__");
        let (severity, message) = match &venv {
            // A committed virtualenv runs this only when someone uses it, for
            // example when an editor picks it as the project's interpreter.
            Some(venv) if !runs => (
                Severity::Warning,
                format!("runs when someone uses the virtualenv committed at {venv}"),
            ),
            _ => {
                let message = "Python runs import lines in .pth files at every interpreter start";
                if in_site {
                    (Severity::Critical, message.to_string())
                } else {
                    let once = "once this file lands in site-packages";
                    (Severity::Warning, format!("{message}, {once}"))
                }
            }
        };
        out.push(
            Finding::new(severity, "pth-import", path, message)
                .line(i + 1)
                .snippet(line),
        );
    }
}

/// The committed virtualenv folder holding this site-packages file, if any.
fn venv_root(tree: &dyn FileTree, path: &str) -> Option<String> {
    let parts: Vec<&str> = super::common::folders(path).collect();
    let site = parts.iter().position(|p| is_site(p))?;
    if let Some(i) = parts[..site].iter().position(|p| VENV_DIRS.contains(p)) {
        return Some(parts[..=i].join("/"));
    }
    for i in (0..site)
        .rev()
        .filter(|&i| parts[i].to_lowercase() == "lib")
    {
        let root = parts[..i].join("/");
        let marker = format!("{root}/pyvenv.cfg");
        if tree.entries().contains_key(marker.trim_start_matches('/')) {
            return Some(if root.is_empty() { ".".into() } else { root });
        }
    }
    None
}

fn startup_module(path: &str) -> Finding {
    let severity = if in_site(path) {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let message = "Python imports this module at every interpreter start when it's on the path";
    Finding::new(severity, "python-startup-module", path, message)
}

fn pyproject(tree: &dyn FileTree, path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(text) = read_text(tree, path) else {
        return out;
    };
    // pip refuses to build from a broken pyproject.toml.
    let Ok(doc) = toml::from_str::<Value>(&text) else {
        return out;
    };
    let doc = as_dict(Some(&doc));

    let build = as_dict(doc.get("build-system"));
    let backend = as_str(build.get("build-backend"));
    if build.contains_key("backend-path") {
        let message =
            "the build backend lives inside the project, so pip install runs project code";
        out.push(
            Finding::new(Severity::Critical, "pyproject-local-backend", path, message)
                .line(find_line(&text, "backend-path"))
                .snippet(&format!("build-backend = {}", backend.unwrap_or("None"))),
        );
    } else if let Some(backend) = backend.filter(|b| !b.is_empty() && !KNOWN_BACKENDS.contains(b)) {
        let message = format!(
            "pip install runs the build backend {}, which dontrun doesn't know",
            repr(backend)
        );
        out.push(
            Finding::new(
                Severity::Warning,
                "pyproject-unknown-backend",
                path,
                message,
            )
            .line(find_line(&text, "build-backend")),
        );
    }
    for req in as_list(build.get("requires"))
        .iter()
        .filter_map(Value::as_str)
    {
        if req.contains(" @ ") || req.contains("://") {
            let message = "pip install fetches a build dependency from a URL, not the index";
            out.push(
                Finding::new(
                    Severity::Warning,
                    "pyproject-build-requires-url",
                    path,
                    message,
                )
                .line(find_line(&text, head(req, 40)))
                .snippet(req),
            );
        }
    }

    let tool = as_dict(doc.get("tool"));
    let mut hooks = Vec::new();
    hatch_hooks(as_dict(tool.get("hatch")), "", &mut hooks);
    for (hook_path, hook) in hooks {
        let custom = hook_path.ends_with(".custom");
        let plugin = hook_path.rsplit('.').next().unwrap_or("");
        let (severity, message) = if custom {
            (
                Severity::Critical,
                "hatch runs a build hook from the project (hatch_build.py by default) on pip \
                 install"
                    .to_string(),
            )
        } else {
            let message = format!(
                "hatch runs the build hook plugin {} on pip install",
                repr(plugin)
            );
            (Severity::Warning, message)
        };
        out.push(
            Finding::new(severity, "hatch-build-hook", path, message)
                .line(find_line(&text, "hooks"))
                .snippet(&format!("[tool.hatch.{hook_path}] {}", py_str(hook))),
        );
    }

    let poetry_build = as_dict(tool.get("poetry")).get("build");
    let script = as_str(poetry_build)
        .filter(|s| !s.is_empty())
        .or_else(|| as_str(as_dict(poetry_build).get("script")))
        .filter(|s| !s.is_empty());
    if let Some(script) = script {
        let message = format!("poetry runs {script} on install and build");
        out.push(
            Finding::new(Severity::Critical, "poetry-build-script", path, message)
                .line(find_line(&text, script)),
        );
    }

    let pdm_build = format!("{}pdm_build.py", parent(path));
    if backend == Some("pdm.backend") && tree.entries().contains_key(&pdm_build) {
        let message = "pdm runs the hooks in pdm_build.py on pip install";
        out.push(Finding::new(
            Severity::Critical,
            "pdm-build-hook",
            pdm_build,
            message,
        ));
    }

    custom_indexes(path, &text, as_dict(tool.get("uv")).get("index"), &mut out);
    out
}

fn is_pypi(url: &str) -> bool {
    PYPI_HOSTS.iter().any(|host| url.contains(host))
}

fn custom_indexes(path: &str, text: &str, listed: Option<&Value>, out: &mut Vec<Finding>) {
    for index in as_list(listed) {
        let url = as_str(as_dict(Some(index)).get("url")).unwrap_or("");
        if !url.is_empty() && !is_pypi(url) {
            out.push(index_finding(path, url, find_line(text, url)));
        }
    }
}

fn hatch_hooks<'a>(
    hatch: &'a Map<String, Value>,
    prefix: &str,
    out: &mut Vec<(String, &'a Value)>,
) {
    for (key, value) in hatch {
        let here = format!("{prefix}{key}");
        if key == "hooks" {
            let hooks = as_dict(Some(value)).iter();
            out.extend(hooks.map(|(name, conf)| (format!("{here}.{name}"), conf)));
        } else if let Value::Object(nested) = value {
            hatch_hooks(nested, &format!("{here}."), out);
        }
    }
}

fn index_finding(path: &str, url: &str, line: Option<usize>) -> Finding {
    let risky = url.starts_with("http://") || has_raw_ip_url(url);
    let (severity, how) = if risky {
        (Severity::Critical, ", over plain HTTP or a raw IP address")
    } else {
        (Severity::Warning, "")
    };
    let message = format!("installs packages from an index other than PyPI{how}");
    Finding::new(severity, "python-custom-index", path, message)
        .line(line)
        .snippet(url)
}

fn requirements(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    for (i, line) in splitlines(&text).into_iter().enumerate() {
        let stripped = strip(partition(line, " #").0);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if let Some(m) = INDEX_OPTION.captures(stripped) {
            if !is_pypi(&m[2]) {
                out.push(index_finding(path, &m[2], Some(i + 1)));
            }
        } else if stripped.starts_with("--trusted-host") {
            let message = "turns off HTTPS checks for a package host";
            out.push(
                Finding::new(Severity::Warning, "pip-trusted-host", path, message)
                    .line(i + 1)
                    .snippet(stripped),
            );
        } else if SOURCE_REQ.is_match(stripped) {
            let risky = has_raw_ip_url(stripped) || stripped.contains("http://");
            let severity = if risky {
                Severity::Critical
            } else {
                Severity::Warning
            };
            let message =
                "installs from source (a repo, URL or local path), which runs its build code";
            out.push(
                Finding::new(severity, "pip-source-requirement", path, message)
                    .line(i + 1)
                    .snippet(stripped),
            );
        }
    }
}

fn pipfile(tree: &dyn FileTree, path: &str, out: &mut Vec<Finding>) {
    let Some(text) = read_text(tree, path) else {
        return;
    };
    let Ok(doc) = toml::from_str::<Value>(&text) else {
        return;
    };
    custom_indexes(path, &text, as_dict(Some(&doc)).get("source"), out);
}
