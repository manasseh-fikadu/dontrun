//! Text and JSON output.
//!
//! Paths and snippets come from the scanned files, so text output escapes
//! control and bidi characters. Otherwise a hostile file could hide a line or
//! rewrite the terminal with escape codes.

use serde_json::{Value, json};

use crate::finding::{Finding, Severity};
use crate::pystr;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const SCHEMA_VERSION: u32 = 1;
const MAX_REFS_SHOWN: usize = 5;
const RESET: &str = "\x1b[0m";
const DIM: &str = "\x1b[2m";

/// Escape every non-printable character, keeping plain spaces.
pub fn safe(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if pystr::is_printable(c) {
            out.push(c);
        } else {
            out.push_str(&format!("\\u{:04x}", c as u32));
        }
    }
    out
}

/// `json.dumps(value, indent=2)`.
pub fn dumps(value: &Value) -> String {
    ascii(&serde_json::to_string_pretty(value).expect("a Value always serializes"))
}

/// `json.dumps(value)`.
pub fn dumps_line(value: &Value) -> String {
    match value {
        Value::Array(items) => {
            format!(
                "[{}]",
                items.iter().map(dumps_line).collect::<Vec<_>>().join(", ")
            )
        }
        Value::Object(map) => {
            let items = map.iter().map(|(k, v)| {
                format!(
                    "{}: {}",
                    dumps_line(&Value::from(k.as_str())),
                    dumps_line(v)
                )
            });
            format!("{{{}}}", items.collect::<Vec<_>>().join(", "))
        }
        other => ascii(&other.to_string()),
    }
}

/// Escape everything outside ASCII, as Python's `json` does.
fn ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c < '\x7f' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

pub fn exit_code(findings: &[Finding]) -> u8 {
    findings.iter().map(|f| f.severity as u8).max().unwrap_or(0)
}

fn count(findings: &[Finding], severity: Severity) -> usize {
    findings.iter().filter(|f| f.severity == severity).count()
}

pub fn to_json(target: &str, findings: &[Finding], refs_scanned: &[String]) -> String {
    let rows: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "severity": f.severity.label(),
                "rule_id": f.rule_id,
                "path": f.path,
                "line": f.line,
                "message": f.message,
                "snippet": f.snippet,
                "refs": f.refs,
            })
        })
        .collect();
    dumps(&json!({
        "schema_version": SCHEMA_VERSION,
        "tool": "dontrun",
        "version": VERSION,
        "target": target,
        "summary": {
            "warning": count(findings, Severity::Warning),
            "critical": count(findings, Severity::Critical),
        },
        "refs_scanned": refs_scanned,
        "findings": rows,
    }))
}

/// The first few refs, and how many more there are.
pub fn shown_refs(refs: &[String]) -> String {
    let shown = refs[..refs.len().min(MAX_REFS_SHOWN)].join(", ");
    match refs.len().checked_sub(MAX_REFS_SHOWN) {
        Some(more) if more > 0 => format!("{shown} and {more} more"),
        _ => shown,
    }
}

pub fn to_text(target: &str, findings: &[Finding], color: bool, refs_scanned: &[String]) -> String {
    let paint = |code: &str, text: String| {
        if color {
            format!("{code}{text}{RESET}")
        } else {
            text
        }
    };
    let mut out = Vec::new();
    for f in findings {
        let (code, name) = match f.severity {
            Severity::Critical => ("\x1b[1;31m", "CRITICAL"),
            Severity::Warning => ("\x1b[33m", "WARNING"),
        };
        let line = f.line.map(|n| format!(":{n}")).unwrap_or_default();
        let label = paint(code, format!("{name:<8}"));
        out.push(format!("{label}  {}{line}  [{}]", safe(&f.path), f.rule_id));
        out.push(format!("          {}", safe(&f.message)));
        if let Some(snippet) = f.snippet.as_deref().filter(|s| !s.is_empty()) {
            out.push(paint(DIM, format!("          > {}", safe(snippet))));
        }
        if !f.refs.is_empty() {
            let shown = safe(&shown_refs(&f.refs));
            out.push(format!(
                "          only on {shown}; checking it out brings this in"
            ));
        }
        out.push(String::new());
    }
    if !refs_scanned.is_empty() {
        out.push(format!(
            "Also scanned {} branches and tags without checking them out.",
            refs_scanned.len()
        ));
    }
    let target = safe(target);
    let critical = count(findings, Severity::Critical);
    let warnings = match count(findings, Severity::Warning) {
        1 => "1 warning".to_string(),
        n => format!("{n} warnings"),
    };
    out.push(if findings.is_empty() {
        format!("{target}: nothing found that runs on its own.")
    } else if critical > 0 {
        format!(
            "{target}: {critical} critical, {warnings}. Don't open, install, test or commit in \
             this project until you've read each finding."
        )
    } else {
        format!("{target}: {warnings}, no critical findings.")
    });
    out.join("\n")
}
