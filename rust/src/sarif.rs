//! SARIF 2.1.0 output, for GitHub code scanning and other tools that read it.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::finding::{Finding, Severity};
use crate::gitobjects::hex;
use crate::report::{VERSION, dumps, shown_refs};
use crate::rules::{RULES, Rule};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO: &str = "https://github.com/wubeZ/dontrun";

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "error",
        Severity::Warning => "warning",
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map_or(String::new(), |c| c.to_uppercase().chain(chars).collect())
}

fn rule_json(rule: &Rule) -> Value {
    let top = rule.severities[0];
    json!({
        "id": rule.id,
        "name": rule.id.split('-').map(capitalize).collect::<String>(),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.why},
        "help": {"text": format!("{}\n\nWhat to do: {}", rule.why, rule.fix)},
        "helpUri": format!("{REPO}/blob/main/docs/rules.md#{}", rule.id),
        "defaultConfiguration": {"level": level(top)},
        "properties": {
            "tags": ["security", rule.area.to_lowercase()],
            // GitHub maps 9.0 and above to critical and 4.0 to 6.9 to medium.
            "security-severity": if top == Severity::Critical { "9.0" } else { "5.0" },
        },
    })
}

fn message(f: &Finding) -> String {
    if f.refs.is_empty() {
        return f.message.clone();
    }
    let shown = shown_refs(&f.refs);
    format!(
        "{} (on branches and tags {shown}, not in the files as given)",
        f.message
    )
}

fn fingerprint(f: &Finding) -> String {
    let snippet = f.snippet.as_deref().unwrap_or("");
    let key = [f.rule_id, &f.path, snippet, &f.refs.join(",")].join("\0");
    hex(&Sha256::digest(key))
}

/// `urllib.parse.quote(path, safe="/")`.
fn quote(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn result(f: &Finding) -> Value {
    let mut region = json!({"startLine": f.line.unwrap_or(1)});
    if let Some(snippet) = f.snippet.as_deref().filter(|s| !s.is_empty()) {
        region["snippet"] = json!({"text": snippet});
    }
    let mut out = json!({
        "ruleId": f.rule_id,
        "ruleIndex": RULES.iter().position(|r| r.id == f.rule_id),
        "level": level(f.severity),
        "message": {"text": message(f)},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": quote(&f.path), "uriBaseId": "%SRCROOT%"},
                "region": region,
            }
        }],
        "partialFingerprints": {"dontrun/v1": fingerprint(f)},
    });
    if !f.refs.is_empty() {
        out["properties"] = json!({"refs": f.refs});
    }
    out
}

pub fn to_sarif(findings: &[Finding], refs_scanned: &[String]) -> String {
    dumps(&json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "dontrun",
                    "version": VERSION,
                    "semanticVersion": VERSION,
                    "informationUri": REPO,
                    "rules": RULES.iter().map(rule_json).collect::<Vec<_>>(),
                }
            },
            "results": findings.iter().map(result).collect::<Vec<_>>(),
            "columnKind": "unicodeCodePoints",
            "properties": {"refsScanned": refs_scanned},
        }],
    }))
}
