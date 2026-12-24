//! Read refs and objects from a `.git` folder through a FileTree.
//!
//! This never runs git. Everything that could blow up in size (zlib streams,
//! delta chains) is decoded with hard limits, because a hostile pack can
//! declare a 10 GB object in a few bytes. Every object's SHA-1 is checked, so
//! a forged store can't build cycles.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Read;
use std::rc::Rc;

use indexmap::IndexMap;
use sha1::{Digest, Sha1};

use crate::pystr;
use crate::tree::{ContentMemo, FileTree};

pub const COMMIT: u8 = 1;
pub const TREE: u8 = 2;
pub const BLOB: u8 = 3;
pub const TAG: u8 = 4;
const OFS_DELTA: u8 = 6;
const REF_DELTA: u8 = 7;
const MAX_DELTA_DEPTH: usize = 64;
const MAX_TAG_DEPTH: usize = 10;

#[derive(Debug)]
pub enum GitError {
    /// An object is missing, corrupt, or over a size limit.
    Read(String),
    /// Unpacking reached the total size limit; later reads will fail too.
    Budget,
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GitError::Read(why) => f.write_str(why),
            GitError::Budget => f.write_str("git objects unpack past the total size limit"),
        }
    }
}

type Result<T> = std::result::Result<T, GitError>;
type Object = (u8, Rc<Vec<u8>>);

fn bad<T>(why: impl Into<String>) -> Result<T> {
    Err(GitError::Read(why.into()))
}

fn type_name(num: u8) -> &'static str {
    match num {
        COMMIT => "commit",
        TREE => "tree",
        BLOB => "blob",
        TAG => "tag",
        _ => "?",
    }
}

fn type_num(name: &[u8]) -> Option<u8> {
    (COMMIT..=TAG).find(|&n| type_name(n).as_bytes() == name)
}

/// A ref's name as people write it.
pub fn short_ref(name: &str) -> String {
    for (prefix, label) in [
        ("refs/heads/", ""),
        ("refs/remotes/", ""),
        ("refs/tags/", "tag "),
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return format!("{label}{rest}");
        }
    }
    name.to_string()
}

struct Pack {
    index: PackIndex,
    data: Vec<u8>,
}

struct PackIndex {
    data: Vec<u8>,
    version: u32,
    count: usize,
}

impl PackIndex {
    fn new(data: Vec<u8>) -> std::result::Result<PackIndex, String> {
        let version = if data.starts_with(b"\xfftOc") {
            be32(&data, 4).unwrap_or(0)
        } else {
            1
        };
        let (count_at, entry_size) = match version {
            1 => (255 * 4, 24),
            2 => (8 + 255 * 4, 28),
            v => return Err(format!("Unknown pack index format {v}")),
        };
        let count = be32(&data, count_at).ok_or("too short")? as usize;
        let needed = count_at + 4 + count * entry_size;
        if data.len() < needed {
            return Err(format!(
                "pack index claims {count} objects but file is only {} bytes (needs at least \
                 {needed})",
                data.len()
            ));
        }
        Ok(PackIndex {
            data,
            version,
            count,
        })
    }

    fn name(&self, i: usize) -> &[u8] {
        let at = if self.version == 1 {
            1024 + i * 24 + 4
        } else {
            1032 + i * 20
        };
        &self.data[at..at + 20]
    }

    fn offset_of(&self, sha: &[u8; 20]) -> Option<usize> {
        let fan_out = if self.version == 1 { 0 } else { 8 };
        let bound = |b: usize| be32(&self.data, fan_out + b * 4).map_or(0, |n| n as usize);
        let first = sha[0] as usize;
        let mut start = if first == 0 { 0 } else { bound(first - 1) };
        let mut end = bound(first).min(self.count);
        while start < end {
            let i = (start + end) / 2;
            match self.name(i).cmp(&sha[..]) {
                std::cmp::Ordering::Less => start = i + 1,
                std::cmp::Ordering::Greater => end = i,
                std::cmp::Ordering::Equal => return self.offset(i),
            }
        }
        None
    }

    fn offset(&self, i: usize) -> Option<usize> {
        if self.version == 1 {
            return be32(&self.data, 1024 + i * 24).map(|n| n as usize);
        }
        let small = be32(&self.data, 1032 + self.count * 24 + i * 4)?;
        if small & 0x8000_0000 == 0 {
            return Some(small as usize);
        }
        let at = 1032 + self.count * 28 + (small & 0x7fff_ffff) as usize * 8;
        let large = self.data.get(at..at + 8)?;
        usize::try_from(u64::from_be_bytes(large.try_into().ok()?)).ok()
    }
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

pub struct TreeItem {
    pub name: Vec<u8>,
    pub mode: u32,
    pub sha: String,
}

/// Look up git objects by SHA-1 in loose files and packs, with size limits.
pub struct ObjectReader<'t> {
    tree: &'t dyn FileTree,
    git_dir: String,
    max_object: u64,
    budget: Cell<i64>,
    packs: RefCell<Option<Rc<Vec<Pack>>>>,
    cache: RefCell<HashMap<(usize, usize), Object>>,
    /// Content-check results by blob id, shared by every ref of this repo.
    pub content_memo: ContentMemo,
}

impl<'t> ObjectReader<'t> {
    pub fn new(tree: &'t dyn FileTree, git_dir: &str, max_object: u64, max_total: u64) -> Self {
        ObjectReader {
            tree,
            git_dir: git_dir.to_string(),
            max_object,
            budget: Cell::new(max_total as i64),
            packs: RefCell::default(),
            cache: RefCell::default(),
            content_memo: ContentMemo::default(),
        }
    }

    /// The type and content for a hex SHA-1.
    pub fn get(&self, sha: &str) -> Result<Object> {
        self.get_at(sha, 0)
    }

    fn get_at(&self, sha: &str, depth: usize) -> Result<Object> {
        // depth counts delta hops across lookups by SHA too, so a cycle of
        // REF_DELTA entries ends instead of recursing forever.
        if depth > MAX_DELTA_DEPTH {
            return bad("delta chain too deep");
        }
        let loose = format!("{}/objects/{}/{}", self.git_dir, &sha[..2], &sha[2..]);
        let (kind, data) = if self.tree.entries().contains_key(&loose) {
            self.read_loose(&loose)?
        } else {
            self.read_packed(sha, depth)?
        };
        if object_sha(kind, &data) != sha {
            return bad(format!("object {sha} doesn't match its hash"));
        }
        Ok((kind, data))
    }

    fn get_kind(&self, sha: &str, expected: u8) -> Result<Rc<Vec<u8>>> {
        let (kind, data) = self.get(sha)?;
        if kind != expected {
            return bad(format!("object {sha} is a {}", type_name(kind)));
        }
        Ok(data)
    }

    /// The id of a commit's tree.
    pub fn commit_tree(&self, sha: &str) -> Result<String> {
        let data = self.get_kind(sha, COMMIT)?;
        match header(&data, b"tree ") {
            Some(tree) => Ok(tree),
            None => bad(format!("object {sha} is malformed: expected tree header")),
        }
    }

    /// The object a tag names.
    fn tag_target(&self, sha: &str) -> Result<String> {
        let data = self.get_kind(sha, TAG)?;
        match header(&data, b"object ") {
            Some(target) => Ok(target),
            None => bad(format!("object {sha} is malformed: expected object header")),
        }
    }

    /// A tree's entries in git order.
    pub fn tree_items(&self, sha: &str) -> Result<Vec<TreeItem>> {
        let data = self.get_kind(sha, TREE)?;
        match parse_tree(&data) {
            Some(items) => Ok(items),
            None => bad(format!("object {sha} is malformed: bad tree entry")),
        }
    }

    // ---- loose objects

    fn read_loose(&self, path: &str) -> Result<Object> {
        let Some(raw) = self.tree.read(path) else {
            return bad(format!("can't read {path}"));
        };
        let mut data = self.inflate(&raw, self.max_object + 64)?;
        let invalid = || GitError::Read(format!("{path} isn't a valid loose object"));
        let end = data.iter().position(|&b| b == 0).ok_or_else(invalid)?;
        let head = std::str::from_utf8(&data[..end]).map_err(|_| invalid())?;
        let (kind, size) = pystr::partition(head, " ");
        let kind = type_num(kind.as_bytes()).ok_or_else(invalid)?;
        let size: usize = size.parse().map_err(|_| invalid())?;
        if size != data.len() - end - 1 {
            return Err(invalid());
        }
        data.drain(..=end);
        Ok((kind, Rc::new(data)))
    }

    // ---- packs

    fn load_packs(&self) -> Result<Rc<Vec<Pack>>> {
        if let Some(packs) = &*self.packs.borrow() {
            return Ok(packs.clone());
        }
        let folder = format!("{}/objects/pack/", self.git_dir);
        let entries = self.tree.entries().keys();
        let mut paths: Vec<&String> = entries
            .filter(|p| p.starts_with(&folder) && p.ends_with(".idx"))
            .collect();
        paths.sort();
        let mut packs = Vec::new();
        for path in paths {
            let index = self.tree.read(path);
            let pack_path = format!("{}.pack", path.trim_end_matches(".idx"));
            let (Some(index), Some(data)) = (index, self.tree.read(&pack_path)) else {
                continue;
            };
            let index = match PackIndex::new(index) {
                Ok(index) => index,
                Err(why) => return bad(format!("{path} isn't a valid pack index: {why}")),
            };
            if !data.starts_with(b"PACK") {
                return bad(format!("{pack_path} isn't a pack file"));
            }
            packs.push(Pack { index, data });
        }
        let packs = Rc::new(packs);
        *self.packs.borrow_mut() = Some(packs.clone());
        Ok(packs)
    }

    fn read_packed(&self, sha: &str, depth: usize) -> Result<Object> {
        let packs = self.load_packs()?;
        let Some(raw) = unhex(sha) else {
            return bad(format!("object {sha} not found"));
        };
        for (n, pack) in packs.iter().enumerate() {
            if let Some(offset) = pack.index.offset_of(&raw) {
                return self.unpack_at(n, &pack.data, offset, depth);
            }
        }
        bad(format!("object {sha} not found"))
    }

    fn unpack_at(&self, pack: usize, data: &[u8], offset: usize, depth: usize) -> Result<Object> {
        let key = (pack, offset);
        if let Some(cached) = self.cache.borrow().get(&key) {
            return Ok(cached.clone());
        }
        if depth > MAX_DELTA_DEPTH {
            return bad("delta chain too deep");
        }
        if offset >= data.len() {
            return bad("pack offset out of range");
        }
        let mut pos = offset;
        let mut next = || -> Result<u8> {
            let byte = data.get(pos).copied();
            pos += 1;
            byte.ok_or_else(|| GitError::Read("bad pack entry header".into()))
        };
        let mut c = next()?;
        let kind = (c >> 4) & 7;
        let mut size = u64::from(c & 15);
        let mut shift = 4;
        while c & 0x80 != 0 {
            if shift > 63 {
                return bad("bad pack entry header");
            }
            c = next()?;
            size |= u64::from(c & 0x7f) << shift;
            shift += 7;
        }
        let base = match kind {
            OFS_DELTA => {
                c = next()?;
                let mut back = usize::from(c & 0x7f);
                while c & 0x80 != 0 {
                    c = next()?;
                    if back > data.len() {
                        return bad("bad delta base offset");
                    }
                    back = ((back + 1) << 7) | usize::from(c & 0x7f);
                }
                if back == 0 || back > offset {
                    return bad("bad delta base offset");
                }
                Some(self.unpack_at(pack, data, offset - back, depth + 1)?)
            }
            REF_DELTA => {
                let Some(raw) = data.get(pos..pos + 20) else {
                    return bad("bad pack entry header");
                };
                pos += 20;
                Some(self.get_at(&hex(raw), depth + 1)?)
            }
            COMMIT..=TAG => None,
            _ => return bad(format!("unknown pack object type {kind}")),
        };
        let compressed = data.get(pos..).unwrap_or(&[]);
        let result = match base {
            None => {
                if size > self.max_object {
                    return bad(format!("object of {size} bytes is over the size limit"));
                }
                let body = self.inflate(compressed, size)?;
                if body.len() as u64 != size {
                    return bad("pack entry size mismatch");
                }
                (kind, Rc::new(body))
            }
            Some((base_kind, base)) => {
                let delta = self.inflate(compressed, self.max_object)?;
                let body = apply_delta(&base, &delta, self.max_object)?;
                self.spend(body.len())?;
                (base_kind, Rc::new(body))
            }
        };
        self.cache.borrow_mut().insert(key, result.clone());
        Ok(result)
    }

    // ---- shared

    fn inflate(&self, compressed: &[u8], limit: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut reader = flate2::bufread::ZlibDecoder::new(compressed).take(limit + 1);
        if let Err(err) = reader.read_to_end(&mut out) {
            return bad(format!("corrupt zlib data: {err}"));
        }
        if out.len() as u64 > limit {
            return bad("object unpacks past the size limit");
        }
        self.spend(out.len())?;
        Ok(out)
    }

    fn spend(&self, size: usize) -> Result<()> {
        self.budget.set(self.budget.get() - size as i64);
        if self.budget.get() < 0 {
            Err(GitError::Budget)
        } else {
            Ok(())
        }
    }
}

/// Apply a git delta, refusing any output bigger than `limit`.
pub fn apply_delta(base: &[u8], delta: &[u8], limit: u64) -> Result<Vec<u8>> {
    fn next(delta: &[u8], pos: &mut usize) -> Result<u8> {
        let byte = delta.get(*pos).copied();
        *pos += 1;
        byte.ok_or_else(|| GitError::Read("truncated delta".into()))
    }
    fn varint(delta: &[u8], pos: &mut usize) -> Result<u64> {
        let (mut value, mut shift) = (0u64, 0);
        loop {
            let c = next(delta, pos)?;
            if shift > 56 {
                return bad("delta size is over the size limit");
            }
            value |= u64::from(c & 0x7f) << shift;
            shift += 7;
            if c & 0x80 == 0 {
                return Ok(value);
            }
        }
    }
    let mut pos = 0;
    if varint(delta, &mut pos)? != base.len() as u64 {
        return bad("delta base size mismatch");
    }
    let target = varint(delta, &mut pos)?;
    if target > limit {
        return bad(format!(
            "delta result of {target} bytes is over the size limit"
        ));
    }
    let mut out = Vec::new();
    while pos < delta.len() {
        let op = next(delta, &mut pos)?;
        if op & 0x80 != 0 {
            let (mut start, mut length) = (0usize, 0usize);
            for i in 0..4 {
                if op & (1 << i) != 0 {
                    start |= usize::from(next(delta, &mut pos)?) << (8 * i);
                }
            }
            for i in 0..3 {
                if op & (1 << (4 + i)) != 0 {
                    length |= usize::from(next(delta, &mut pos)?) << (8 * i);
                }
            }
            if length == 0 {
                length = 0x10000;
            }
            let Some(copied) = base.get(start..start + length) else {
                return bad("delta copies past the end of its base");
            };
            out.extend_from_slice(copied);
        } else if op != 0 {
            let end = (pos + usize::from(op)).min(delta.len());
            out.extend_from_slice(&delta[pos..end]);
            pos += usize::from(op);
        } else {
            return bad("delta has a reserved opcode");
        }
        if out.len() as u64 > target {
            return bad("delta writes past its declared size");
        }
    }
    if out.len() as u64 != target {
        return bad("delta result size mismatch");
    }
    Ok(out)
}

/// A header at the start of a commit or tag that holds an object id.
fn header(data: &[u8], name: &[u8]) -> Option<String> {
    let value = data.strip_prefix(name)?;
    let value = value.split(|&b| b == b'\n').next()?;
    std::str::from_utf8(value)
        .ok()
        .filter(|v| is_sha(v))
        .map(str::to_string)
}

fn parse_tree(data: &[u8]) -> Option<Vec<TreeItem>> {
    let mut items: IndexMap<Vec<u8>, TreeItem> = IndexMap::new();
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|&b| b == b' ')?;
        let mode = u32::from_str_radix(std::str::from_utf8(&rest[..space]).ok()?, 8).ok()?;
        rest = &rest[space + 1..];
        let nul = rest.iter().position(|&b| b == 0)?;
        let name = rest[..nul].to_vec();
        let sha = hex(rest.get(nul + 1..nul + 21)?);
        rest = &rest[nul + 21..];
        items.insert(name.clone(), TreeItem { name, mode, sha });
    }
    let mut items: Vec<TreeItem> = items.into_values().collect();
    items.sort_by_cached_key(|item| {
        let mut key = item.name.clone();
        if item.mode & 0o170000 == 0o040000 {
            key.push(b'/');
        }
        key
    });
    Some(items)
}

pub fn hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(sha: &str) -> Option<[u8; 20]> {
    let mut out = [0; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(sha.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

pub fn object_header(kind: u8, size: usize) -> String {
    format!("{} {size}\0", type_name(kind))
}

pub fn object_sha(kind: u8, data: &[u8]) -> String {
    let mut hash = Sha1::new();
    hash.update(object_header(kind, data.len()));
    hash.update(data);
    hex(&hash.finalize())
}

/// Every ref name and the hex SHA-1 it names, from loose refs and packed-refs.
///
/// Symbolic refs (`ref: refs/heads/main`) are left out; the ref they name is
/// already listed. A detached HEAD shows up as "HEAD".
pub fn read_refs(tree: &dyn FileTree, git_dir: &str) -> BTreeMap<String, String> {
    let text = |path: &str| crate::tree::read_text(tree, path).unwrap_or_default();
    let mut refs = BTreeMap::new();
    let packed = format!("{git_dir}/packed-refs");
    if tree.entries().contains_key(&packed) {
        for line in pystr::splitlines(&text(&packed)) {
            if let [sha, name] = pystr::split(line)[..]
                && is_sha(sha)
                && name.starts_with("refs/")
            {
                refs.insert(name.to_string(), sha.to_string());
            }
        }
    }
    // Loose refs override packed ones, as in git.
    let prefix = format!("{git_dir}/refs/");
    for path in tree.entries().keys() {
        if let Some(name) = path.strip_prefix(&prefix) {
            let value = text(path);
            if is_sha(pystr::strip(&value)) {
                refs.insert(format!("refs/{name}"), pystr::strip(&value).to_string());
            }
        }
    }
    let head = format!("{git_dir}/HEAD");
    if tree.entries().contains_key(&head) {
        let value = text(&head);
        if is_sha(pystr::strip(&value)) {
            refs.insert("HEAD".into(), pystr::strip(&value).to_string());
        }
    }
    refs
}

/// Follow annotated tags to a commit. None if the ref names a tree or blob.
pub fn peel_to_commit(reader: &ObjectReader, sha: &str) -> Result<Option<String>> {
    let mut sha = sha.to_string();
    for _ in 0..MAX_TAG_DEPTH {
        match reader.get(&sha)?.0 {
            COMMIT => return Ok(Some(sha)),
            TAG => sha = reader.tag_target(&sha)?,
            _ => return Ok(None),
        }
    }
    bad("tag chain too long")
}

fn is_sha(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_copies_and_inserts() {
        // Copy bytes 0..4, then insert "!!".
        let delta = [5, 6, 0x90, 4, 2, b'!', b'!'];
        assert_eq!(apply_delta(b"hello", &delta, 100).unwrap(), b"hell!!");
    }

    #[test]
    fn hostile_deltas_are_refused() {
        let cases: [&[u8]; 6] = [
            &[],
            &[2, 1],
            &[1, 0xff, 0xff, 0xff, 0xff, 0x7f],
            &[1, 1, 0x91, 5, 1],
            &[1, 1, 2, b'a', b'b'],
            &[1, 1, 0],
        ];
        for delta in cases {
            assert!(apply_delta(b"x", delta, 1024 * 1024).is_err(), "{delta:?}");
        }
    }
}
