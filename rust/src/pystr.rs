//! The parts of Python's `str` whose behavior differs from Rust's.

use unicode_general_category::{GeneralCategory as G, get_general_category};

pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

pub fn lstrip(s: &str) -> &str {
    s.trim_start_matches(is_space)
}

pub fn rstrip(s: &str) -> &str {
    s.trim_end_matches(is_space)
}

pub fn strip_quotes(s: &str) -> &str {
    s.trim_matches(['"', '\''])
}

pub fn split(s: &str) -> Vec<&str> {
    s.split(is_space).filter(|w| !w.is_empty()).collect()
}

pub fn splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let ends = matches!(
            c,
            '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
        );
        if !ends {
            continue;
        }
        out.push(&s[start..i]);
        start = i + c.len_utf8();
        if c == '\r' && chars.next_if(|&(_, n)| n == '\n').is_some() {
            start += 1;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// The first `n` characters.
pub fn head(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// `str.partition`.
pub fn partition<'a>(s: &'a str, sep: &str) -> (&'a str, &'a str) {
    s.split_once(sep).unwrap_or((s, ""))
}

pub fn is_printable(c: char) -> bool {
    if c.is_ascii() {
        return (' '..='~').contains(&c);
    }
    !matches!(
        get_general_category(c),
        G::Control
            | G::Format
            | G::Surrogate
            | G::PrivateUse
            | G::Unassigned
            | G::LineSeparator
            | G::ParagraphSeparator
            | G::SpaceSeparator
    )
}

/// `repr(s)`.
pub fn repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(quote);
    out
}

/// `data.decode("utf-8", errors="replace")`.
pub fn decode(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

/// How Python prints an `OSError`.
pub fn os_error(err: &std::io::Error, path: &str) -> String {
    match err.raw_os_error() {
        Some(code) => {
            let text = err.to_string();
            let text = text.split(" (os error").next().unwrap_or("");
            format!("[Errno {code}] {text}: {}", repr(path))
        }
        None => err.to_string(),
    }
}

/// `posixpath.normpath`.
pub fn normpath(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            _ => parts.push(part),
        }
    }
    match (rooted, parts.is_empty()) {
        (true, _) => format!("/{}", parts.join("/")),
        (false, true) => ".".into(),
        (false, false) => parts.join("/"),
    }
}

/// `str(pathlib.Path(path))`.
pub fn path_str(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    match (path.starts_with('/'), parts.is_empty()) {
        (true, _) => format!("/{}", parts.join("/")),
        (false, true) => ".".into(),
        (false, false) => parts.join("/"),
    }
}

/// `fnmatch.fnmatchcase`: `*`, `?`, `[seq]` and `[!seq]`, where `*` also matches `/`.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut n, mut p) = (0, 0);
    // Where to go on after the last `*` if what follows doesn't match.
    let mut retry: Option<(usize, usize)> = None;
    loop {
        if pattern.get(p) == Some(&'*') {
            retry = Some((n, p + 1));
            p += 1;
            continue;
        }
        if n == name.len() && p == pattern.len() {
            return true;
        }
        let step = name.get(n).and_then(|c| match_one(*c, &pattern[p..]));
        if let Some(used) = step {
            n += 1;
            p += used;
        } else if let Some((from, after)) = retry.filter(|(from, _)| *from < name.len()) {
            retry = Some((from + 1, after));
            (n, p) = (from + 1, after);
        } else {
            return false;
        }
    }
}

/// How much of the pattern matched one character.
fn match_one(c: char, pattern: &[char]) -> Option<usize> {
    match *pattern.first()? {
        '?' => Some(1),
        '[' => {
            let negated = pattern.get(1) == Some(&'!');
            let start = if negated { 2 } else { 1 };
            // A `]` right at the start is part of the set.
            let end = (start + 1..pattern.len()).find(|&i| pattern[i] == ']');
            let Some(end) = end else {
                return (c == '[').then_some(1);
            };
            let set = &pattern[start..end];
            let mut found = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == '-' {
                    found |= (set[i]..=set[i + 2]).contains(&c);
                    i += 3;
                } else {
                    found |= set[i] == c;
                    i += 1;
                }
            }
            (found != negated).then_some(end + 1)
        }
        literal => (literal == c).then_some(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        for (pattern, name, want) in [
            ("tests/*", "tests/a/b.py", true),
            ("tests/*", "src/tests/a", false),
            ("*.py", "a/b.py", true),
            ("a*b*c", "aXbXbc", true),
            ("a?c", "abc", true),
            ("a[!b]c", "abc", false),
            ("a[0-9]c", "a5c", true),
            ("a[]]c", "a]c", true),
            ("a[c", "a[c", true),
            ("", "", true),
            ("*", "", true),
        ] {
            assert_eq!(fnmatch(name, pattern), want, "{pattern} {name}");
        }
    }

    #[test]
    fn python_strings() {
        assert_eq!(splitlines("a\r\nb\x0cc\n"), ["a", "b", "c"]);
        assert_eq!(repr("it's\u{202e}\n"), r#""it's\u202e\n""#);
        assert_eq!(path_str("./a//b/"), "a/b");
        assert_eq!(path_str("./"), ".");
        assert_eq!(normpath("a/../../b/./c"), "../b/c");
    }
}
