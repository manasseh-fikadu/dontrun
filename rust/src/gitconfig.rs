//! Git config parsing, following dulwich's `ConfigFile`, which the Python
//! version uses. The error texts match, since a finding quotes them.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

const MAX_INCLUDE_DEPTH: usize = 10;

/// `(name,)` or `(name, subsection)`.
pub type SectionName = Vec<Vec<u8>>;

/// `(key, value)`.
pub type Item = (Vec<u8>, Vec<u8>);

#[derive(Default)]
pub struct ConfigFile {
    sections: Vec<(SectionName, Vec<Item>)>,
}

struct Includes {
    dir: PathBuf,
    seen: HashSet<PathBuf>,
    depth: usize,
}

impl ConfigFile {
    /// Parse config text from a scanned project.
    pub fn parse(data: &[u8]) -> Result<ConfigFile, String> {
        ConfigFile::read(data, None)
    }

    /// Read one of the user's own config files, following `include.path`.
    pub fn from_path(path: &Path) -> Result<ConfigFile, String> {
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        let dir = path.parent().unwrap_or(Path::new("")).to_path_buf();
        ConfigFile::read(
            &data,
            Some(&mut Includes {
                dir,
                seen: HashSet::new(),
                depth: 0,
            }),
        )
    }

    pub fn sections(&self) -> impl Iterator<Item = &SectionName> {
        self.sections.iter().map(|(name, _)| name)
    }

    /// Every setting in file order, with repeated keys kept.
    pub fn items(&self, section: &SectionName) -> &[Item] {
        let found = self
            .sections
            .iter()
            .find(|(name, _)| same_section(name, section));
        found.map_or(&[], |(_, items)| items)
    }

    /// The last value of a key.
    pub fn get(&self, section: &str, key: &str) -> Option<&[u8]> {
        let items = self.items(&vec![section.as_bytes().to_vec()]);
        let found = items
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(key.as_bytes()));
        found.map(|(_, value)| value.as_slice())
    }

    fn section_mut(&mut self, name: &SectionName) -> &mut Vec<(Vec<u8>, Vec<u8>)> {
        let at = match self
            .sections
            .iter()
            .position(|(n, _)| same_section(n, name))
        {
            Some(at) => at,
            None => {
                self.sections.push((name.clone(), Vec::new()));
                self.sections.len() - 1
            }
        };
        &mut self.sections[at].1
    }

    fn read(data: &[u8], mut includes: Option<&mut Includes>) -> Result<ConfigFile, String> {
        let mut out = ConfigFile::default();
        let mut section: Option<SectionName> = None;
        let mut pending: Option<(Vec<u8>, Vec<u8>)> = None;
        for (number, line) in data.split_inclusive(|&b| b == b'\n').enumerate() {
            let line = if number == 0 {
                line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line)
            } else {
                line
            };
            let mut line = line.trim_ascii_start().to_vec();
            let (key, value) = if let Some((key, mut value)) = pending.take() {
                if let Some(more) = continued(&line) {
                    value.extend_from_slice(more);
                    pending = Some((key, value));
                    continue;
                }
                value.extend_from_slice(&line);
                (key, value)
            } else {
                if line.first() == Some(&b'[') {
                    let (name, rest) = parse_header(&line)?;
                    out.section_mut(&name);
                    section = Some(name);
                    line = rest;
                }
                if strip_comments(&line).trim_ascii().is_empty() {
                    continue;
                }
                if section.is_none() {
                    return Err(format!("setting {} without section", repr_bytes(&line)));
                }
                let (key, value) = match line.iter().position(|&b| b == b'=') {
                    Some(at) => (&line[..at], &line[at + 1..]),
                    None => (&line[..], &b"true"[..]),
                };
                let key = key.trim_ascii();
                if !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
                    return Err(format!("invalid variable name {}", repr_bytes(key)));
                }
                if let Some(start) = continued(value) {
                    pending = Some((key.to_vec(), start.to_vec()));
                    continue;
                }
                (key.to_vec(), value.to_vec())
            };
            let value = parse_string(&value)?;
            let name = section.clone().unwrap_or_default();
            out.section_mut(&name).push((key.clone(), value.clone()));
            // includeIf conditions depend on a repo, and there is none here.
            let is_include = name[0].eq_ignore_ascii_case(b"include") && key == b"path";
            if let (true, Some(includes)) = (is_include, includes.as_deref_mut()) {
                out.include(&value, includes)?;
            }
        }
        Ok(out)
    }

    fn include(&mut self, value: &[u8], includes: &mut Includes) -> Result<(), String> {
        let path = expand_user(&String::from_utf8_lossy(value));
        let path = includes.dir.join(path);
        let Ok(real) = path.canonicalize() else {
            return Ok(());
        };
        if includes.seen.contains(&real) {
            return Ok(());
        }
        let Ok(data) = std::fs::read(&path) else {
            return Ok(());
        };
        includes.seen.insert(real);
        if includes.depth >= MAX_INCLUDE_DEPTH {
            return Err(format!(
                "Maximum include depth ({MAX_INCLUDE_DEPTH}) exceeded"
            ));
        }
        let mut inner = Includes {
            dir: path.parent().unwrap_or(Path::new("")).to_path_buf(),
            seen: includes.seen.clone(),
            depth: includes.depth + 1,
        };
        let other = ConfigFile::read(&data, Some(&mut inner))?;
        for (name, items) in other.sections {
            self.section_mut(&name).extend(items);
        }
        Ok(())
    }
}

pub fn expand_user(path: &str) -> PathBuf {
    match (path.strip_prefix('~'), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            PathBuf::from(home).join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(path),
    }
}

fn same_section(a: &SectionName, b: &SectionName) -> bool {
    a.len() == b.len() && a[0].eq_ignore_ascii_case(&b[0]) && a[1..] == b[1..]
}

/// The value without its `\` and newline, if the setting goes on in the next line.
fn continued(value: &[u8]) -> Option<&[u8]> {
    let body = value.strip_suffix(b"\n")?;
    let body = body
        .strip_suffix(b"\r")
        .filter(|b| b.ends_with(b"\\"))
        .unwrap_or(body);
    let slashes = body.iter().rev().take_while(|&&b| b == b'\\').count();
    (slashes % 2 == 1).then(|| &body[..body.len() - 1])
}

fn strip_comments(line: &[u8]) -> &[u8] {
    let mut quoted = false;
    for (i, &b) in line.iter().enumerate() {
        if b == b'"' {
            quoted = !quoted;
        } else if !quoted && (b == b'#' || b == b';') {
            return &line[..i];
        }
    }
    line
}

fn parse_header(line: &[u8]) -> Result<(SectionName, Vec<u8>), String> {
    let line = strip_comments(line).trim_ascii_end();
    let (mut quoted, mut escaped, mut end) = (false, false, None);
    for (i, &b) in line.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'"' => quoted = !quoted,
            b'\\' => escaped = true,
            b']' if !quoted => {
                end = Some(i);
                break;
            }
            _ => {}
        }
    }
    let end = end.ok_or("expected trailing ]")?;
    let rest = line[end + 1..].to_vec();
    let inner = &line[1..end];
    let Some(space) = inner.iter().position(|&b| b == b' ') else {
        check_section_name(inner)?;
        let name = match inner.iter().position(|&b| b == b'.') {
            Some(dot) => vec![inner[..dot].to_vec(), inner[dot + 1..].to_vec()],
            None => vec![inner.to_vec()],
        };
        return Ok((name, rest));
    };
    let (name, mut sub) = (&inner[..space], &inner[space + 1..]);
    let is_quoted = |s: &[u8]| s.first() == Some(&b'"') && s.last() == Some(&b'"');
    if !is_quoted(sub) && name != b"includeIf" {
        return Err(format!("Invalid subsection {}", repr_bytes(sub)));
    }
    if !is_quoted(sub) {
        sub = sub.trim_ascii();
    }
    let sub = if is_quoted(sub) {
        unescape_subsection(sub.get(1..sub.len() - 1).unwrap_or(b""))
    } else {
        sub.to_vec()
    };
    check_section_name(name)?;
    Ok((vec![name.to_vec(), sub], rest))
}

fn check_section_name(name: &[u8]) -> Result<(), String> {
    if name
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'.')
    {
        return Ok(());
    }
    Err(format!("invalid section name {}", repr_bytes(name)))
}

fn unescape_subsection(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < name.len() {
        if name[i] == b'\\' && i + 1 < name.len() {
            i += 1;
        }
        out.push(name[i]);
        i += 1;
    }
    out
}

fn parse_string(value: &[u8]) -> Result<Vec<u8>, String> {
    let value = value.trim_ascii();
    let mut out = Vec::new();
    let mut spaces = Vec::new();
    let mut quoted = false;
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        match b {
            b'\\' => {
                out.append(&mut spaces);
                i += 1;
                match value.get(i) {
                    Some(&c @ (b'\\' | b'"')) => out.push(c),
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'b') => out.push(8),
                    // Not an escape: keep the backslash and read the next byte as usual.
                    _ => {
                        out.push(b'\\');
                        continue;
                    }
                }
            }
            b'"' => quoted = !quoted,
            b'#' | b';' if !quoted => break,
            b'\t' | b' ' if quoted => out.push(b),
            b'\t' | b' ' => spaces.push(b),
            _ => {
                out.append(&mut spaces);
                out.push(b);
            }
        }
        i += 1;
    }
    if quoted {
        return Err("missing end quote".into());
    }
    Ok(out)
}

fn repr_bytes(data: &[u8]) -> String {
    let quote = if data.contains(&b'\'') && !data.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut out = format!("b{quote}");
    for &b in data {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if b as char == quote => {
                out.push('\\');
                out.push(quote);
            }
            b' '..=b'~' => out.push(b as char),
            b => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push(quote);
    out
}
