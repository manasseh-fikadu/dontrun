//! `json.loads` and the helpers that read untyped values.

use std::sync::LazyLock;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::pystr;

/// Python's parser gives up past its recursion limit of 1000.
const MAX_DEPTH: usize = 900;

/// Parse JSON, or None if Python's parser would refuse it.
pub fn parse(text: &str) -> Option<Value> {
    let text = prepare(text)?;
    let mut parser = serde_json::Deserializer::from_str(&text);
    parser.disable_recursion_limit();
    let value = Value::deserialize(&mut parser).ok()?;
    parser.end().ok()?;
    Some(value)
}

/// Parse JSONC (comments and trailing commas) as VS Code reads it.
pub fn parse_jsonc(text: &str) -> Option<Value> {
    parse(&drop_trailing_commas(&drop_comments(text)))
}

/// Replace lone surrogates such as `\ud800` with U+FFFD and NaN with a number,
/// and check the depth.
///
/// serde_json refuses these, while Python's parser accepts them, so a file
/// could otherwise use one to hide from the scan.
fn prepare(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let unit = |at: usize| -> Option<u32> {
        let digits = bytes.get(at..at + 6)?.strip_prefix(b"\\u")?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
    };
    let mut out = String::with_capacity(text.len());
    let (mut copied, mut i, mut depth, mut quoted) = (0, 0, 0usize, false);
    while i < bytes.len() {
        match bytes[i] {
            b'"' => quoted = !quoted,
            b'[' | b'{' if !quoted => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return None;
                }
            }
            b']' | b'}' if !quoted => depth = depth.saturating_sub(1),
            // Python also reads these as numbers.
            b'N' | b'I' if !quoted => {
                let name = ["NaN", "Infinity"]
                    .into_iter()
                    .find(|n| text[i..].starts_with(n));
                if let Some(name) = name {
                    out.push_str(&text[copied..i]);
                    out.push('1');
                    i += name.len();
                    copied = i;
                    continue;
                }
            }
            b'\\' if quoted => match unit(i) {
                Some(0xd800..=0xdbff) if matches!(unit(i + 6), Some(0xdc00..=0xdfff)) => {
                    i += 12;
                    continue;
                }
                Some(0xd800..=0xdfff) => {
                    out.push_str(&text[copied..i]);
                    out.push('\u{fffd}');
                    i += 6;
                    copied = i;
                    continue;
                }
                _ => i += 1,
            },
            _ => {}
        }
        i += 1;
    }
    out.push_str(&text[copied..]);
    Some(out)
}

/// Index just past the JSON string that starts at `text[i]`, a quote.
fn string_end(text: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    while j < text.len() && text[j] != b'"' {
        j += if text[j] == b'\\' { 2 } else { 1 };
    }
    (j + 1).min(text.len())
}

fn find(text: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let rest = text.get(from..)?;
    rest.windows(needle.len())
        .position(|w| w == needle)
        .map(|at| at + from)
}

fn into_string(bytes: Vec<u8>) -> String {
    // Only whole ASCII tokens are dropped, so this stays valid UTF-8.
    String::from_utf8(bytes).unwrap_or_default()
}

fn drop_comments(text: &str) -> String {
    let text = text.as_bytes();
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] == b'"' {
            let j = string_end(text, i);
            out.extend_from_slice(&text[i..j]);
            i = j;
        } else if text[i..].starts_with(b"//") {
            i = find(text, b"\n", i).unwrap_or(text.len());
        } else if text[i..].starts_with(b"/*") {
            i = find(text, b"*/", i + 2).map_or(text.len(), |end| end + 2);
            out.push(b' ');
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    into_string(out)
}

fn drop_trailing_commas(text: &str) -> String {
    let text = text.as_bytes();
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] == b'"' {
            let j = string_end(text, i);
            out.extend_from_slice(&text[i..j]);
            i = j;
            continue;
        }
        if text[i] == b',' {
            let next = text[i + 1..].iter().find(|b| !b" \t\r\n".contains(b));
            if matches!(next, Some(b'}' | b']')) {
                i += 1;
                continue;
            }
        }
        out.push(text[i]);
        i += 1;
    }
    into_string(out)
}

static EMPTY: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);

/// The value if it's a JSON object, else an empty one.
pub fn as_dict(value: Option<&Value>) -> &Map<String, Value> {
    value.and_then(Value::as_object).unwrap_or(&EMPTY)
}

pub fn as_list(value: Option<&Value>) -> &[Value] {
    value.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

pub fn as_str(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

pub fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// A command given as a string, a list of args, or an object of named
/// commands. None when it's missing or empty.
pub fn command_text(value: Option<&Value>) -> Option<String> {
    let text = match value? {
        Value::String(s) => s.clone(),
        Value::Array(items) => items.iter().map(py_str).collect::<Vec<_>>().join(" "),
        Value::Object(map) => {
            let parts: Vec<String> = map.values().filter_map(|v| command_text(Some(v))).collect();
            parts.join(" && ")
        }
        _ => return None,
    };
    Some(text).filter(|t| !t.is_empty())
}

/// `str(value)`.
pub fn py_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => py_repr(other),
    }
}

/// `repr(value)`.
fn py_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => pystr::repr(s),
        Value::Array(items) => {
            format!(
                "[{}]",
                items.iter().map(py_repr).collect::<Vec<_>>().join(", ")
            )
        }
        Value::Object(map) => {
            let items = map
                .iter()
                .map(|(k, v)| format!("{}: {}", pystr::repr(k), py_repr(v)));
            format!("{{{}}}", items.collect::<Vec<_>>().join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lone_surrogates_and_deep_nesting() {
        assert_eq!(parse(r#"["\ud800x"]"#).unwrap()[0], "\u{fffd}x");
        assert_eq!(parse(r#"["\ud83d\ude00"]"#).unwrap()[0], "😀");
        assert_eq!(parse(r#"["\\ud800"]"#).unwrap()[0], "\\ud800");
        assert!(parse(r#"[NaN, -Infinity, 1e999, "NaN"]"#).unwrap()[3] == "NaN");
        let nested = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(parse(&nested(500)).is_some());
        assert!(parse(&nested(100_000)).is_none());
    }

    #[test]
    fn jsonc() {
        let text = "{ // note\n \"a\": \"//x,}\", /* b */ \"b\": [1, 2,], }";
        assert_eq!(
            parse_jsonc(text).unwrap().to_string(),
            r#"{"a":"//x,}","b":[1,2]}"#
        );
    }
}
