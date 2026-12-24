//! Read-only views of a folder or a zip, so every check sees the same interface.
//!
//! Nothing here extracts, executes or follows links. Problems found while
//! listing become findings in `issues` instead of errors, so one bad entry
//! doesn't stop the scan.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use rawzip::{CompressionMethod, CreatorSystem, ReaderAt, ZipArchive, ZipArchiveEntryWayfinder};

use crate::finding::{Finding, Severity};
use crate::pystr;

pub const MIB: u64 = 1024 * 1024;

/// A small file can compress far past any sane ratio, so the ratio limit only
/// applies to entries bigger than this.
const RATIO_CHECK_MIN_SIZE: u64 = MIB;

/// A file or symlink in a tree. Directories aren't listed.
#[derive(Clone, Debug)]
pub struct Entry {
    /// None when the size is unknown until read (git trees).
    pub size: Option<u64>,
    /// Set for symlinks.
    pub link_target: Option<String>,
}

impl Entry {
    pub fn file(size: Option<u64>) -> Entry {
        Entry {
            size,
            link_target: None,
        }
    }

    pub fn symlink(target: String) -> Entry {
        Entry {
            size: Some(target.chars().count() as u64),
            link_target: Some(target),
        }
    }

    pub fn is_file(&self) -> bool {
        self.link_target.is_none()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_file_size: u64,
    pub max_total_size: u64,
    pub max_entries: usize,
    pub max_ratio: f64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_file_size: 50 * MIB,
            max_total_size: 500 * MIB,
            max_entries: 100_000,
            max_ratio: 100.0,
        }
    }
}

pub type Entries = IndexMap<String, Entry>;
pub type ContentMemo = RefCell<HashMap<String, Vec<Finding>>>;

pub trait FileTree {
    /// Every readable file and symlink, keyed by relative `/` path.
    fn entries(&self) -> &Entries;
    /// Findings about the tree itself, collected while listing and reading.
    fn issues(&self) -> Vec<Finding>;
    /// A file's bytes, or None (and record an issue) if unreadable.
    fn read(&self, path: &str) -> Option<Vec<u8>>;
    /// Only git trees have these.
    fn blob_id(&self, _path: &str) -> Option<&str> {
        None
    }
    fn content_memo(&self) -> Option<&ContentMemo> {
        None
    }
}

pub fn read_text(tree: &dyn FileTree, path: &str) -> Option<String> {
    tree.read(path).map(|data| pystr::decode(&data))
}

/// True if a symlink at `entry_path` pointing at `target` leaves the tree.
pub fn escapes_root(entry_path: &str, target: &str) -> bool {
    let target = target.replace('\\', "/");
    if target.starts_with('/') || has_drive(&target) {
        return true;
    }
    let mut depth = entry_path.matches('/').count() as i64;
    for part in target.split('/') {
        if part == ".." {
            depth -= 1;
            if depth < 0 {
                return true;
            }
        } else if !part.is_empty() && part != "." {
            depth += 1;
        }
    }
    false
}

fn has_drive(path: &str) -> bool {
    let mut chars = path.chars();
    chars.next().is_some_and(char::is_alphabetic) && chars.next() == Some(':')
}

fn too_large(path: &str, size: u64) -> Finding {
    let message = format!("not scanned: {size} bytes is over the per-file limit");
    Finding::new(Severity::Warning, "file-too-large", path, message)
}

fn unreadable(path: &str, why: impl std::fmt::Display) -> Finding {
    Finding::new(
        Severity::Warning,
        "unreadable",
        path,
        format!("not scanned: {why}"),
    )
}

/// A folder on disk. Symlinks are listed, never followed.
pub struct DirTree {
    root: PathBuf,
    limits: Limits,
    entries: Entries,
    issues: RefCell<Vec<Finding>>,
    /// Real locations of files whose names aren't valid UTF-8.
    odd_names: HashMap<String, PathBuf>,
}

impl DirTree {
    pub fn new(root: &Path, limits: Limits) -> DirTree {
        let mut tree = DirTree {
            root: root.to_path_buf(),
            limits,
            entries: Entries::new(),
            issues: RefCell::default(),
            odd_names: HashMap::new(),
        };
        tree.walk(root, "");
        tree
    }

    fn walk(&mut self, folder: &Path, prefix: &str) {
        let children = fs::read_dir(folder).and_then(|dir| dir.collect::<Result<Vec<_>, _>>());
        let mut children = match children {
            Ok(children) => children,
            Err(err) => {
                let at = if prefix.is_empty() { "." } else { prefix };
                let why = pystr::os_error(&err, &folder.to_string_lossy());
                self.issues.get_mut().push(unreadable(at, why));
                return;
            }
        };
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let name = child.file_name();
            let path = format!("{prefix}{}", name.to_string_lossy());
            let full = child.path();
            // Doesn't follow symlinks.
            let Ok(meta) = child.metadata() else { continue };
            if meta.is_symlink() {
                let Ok(target) = fs::read_link(&full) else {
                    continue;
                };
                let mut target = target.to_string_lossy().into_owned();
                if cfg!(windows) {
                    target = target.replace('\\', "/");
                }
                self.entries.insert(path, Entry::symlink(target));
            } else if meta.is_dir() {
                self.walk(&full, &format!("{path}/"));
            } else if meta.is_file() {
                if meta.len() > self.limits.max_file_size {
                    self.issues.get_mut().push(too_large(&path, meta.len()));
                    continue;
                }
                if full.to_str().is_none() {
                    self.odd_names.insert(path.clone(), full);
                }
                self.entries.insert(path, Entry::file(Some(meta.len())));
            }
            // Sockets, fifos and devices are skipped: reading a fifo would hang.
        }
    }
}

fn open_no_follow(path: &Path) -> std::io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // If the file was swapped for a symlink after listing, fail instead
        // of reading wherever it now points.
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

impl FileTree for DirTree {
    fn entries(&self) -> &Entries {
        &self.entries
    }

    fn issues(&self) -> Vec<Finding> {
        self.issues.borrow().clone()
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        if !self.entries.get(path)?.is_file() {
            return None;
        }
        let full = self
            .odd_names
            .get(path)
            .cloned()
            .unwrap_or_else(|| self.root.join(path));
        let mut data = Vec::new();
        let read = open_no_follow(&full)
            .and_then(|f| f.take(self.limits.max_file_size + 1).read_to_end(&mut data));
        if let Err(err) = read {
            let why = pystr::os_error(&err, &full.to_string_lossy());
            self.issues.borrow_mut().push(unreadable(path, why));
            return None;
        }
        if data.len() as u64 > self.limits.max_file_size {
            let message = "not scanned: grew past the limit";
            let issue = Finding::new(Severity::Warning, "file-too-large", path, message);
            self.issues.borrow_mut().push(issue);
            return None;
        }
        Some(data)
    }
}

struct ZipInfo {
    name: String,
    encrypted: bool,
    size: u64,
    compressed: u64,
    method: CompressionMethod,
    /// The Unix mode, or 0 when another system made the entry.
    mode: u32,
    crc: u32,
    at: ZipArchiveEntryWayfinder,
}

/// A zip file, read in place without extracting anything.
pub struct ZipTree<R> {
    archive: ZipArchive<R>,
    limits: Limits,
    entries: Entries,
    issues: RefCell<Vec<Finding>>,
    infos: HashMap<String, ZipInfo>,
}

impl<R: ReaderAt> ZipTree<R> {
    pub fn new(archive: ZipArchive<R>, limits: Limits) -> Result<ZipTree<R>, rawzip::Error> {
        let mut infos = Vec::new();
        let mut buffer = vec![0; rawzip::RECOMMENDED_BUFFER_SIZE];
        let mut listing = archive.entries(&mut buffer);
        while let Some(e) = listing.next_entry()? {
            let raw = e.file_path().as_bytes();
            let name = if e.flags().bits() & 0x800 != 0 {
                pystr::decode(raw)
            } else {
                raw.iter().map(|&b| cp437(b)).collect()
            };
            // zipfile cuts a name at the first NUL.
            let name = pystr::partition(&name, "\0").0.to_string();
            let unix = e.version_made_by().creator_system() == CreatorSystem::UNIX;
            infos.push(ZipInfo {
                name,
                encrypted: e.flags().is_encrypted(),
                size: e.uncompressed_size_hint(),
                compressed: e.compressed_size_hint(),
                method: e.compression_method(),
                mode: if unix {
                    e.external_attributes() >> 16
                } else {
                    0
                },
                crc: e.crc32(),
                at: e.wayfinder(),
            });
        }
        let mut tree = ZipTree {
            archive,
            limits,
            entries: Entries::new(),
            issues: RefCell::default(),
            infos: HashMap::new(),
        };
        tree.list(infos);
        Ok(tree)
    }

    fn issue(&self, severity: Severity, rule: &'static str, path: &str, message: String) {
        self.issues
            .borrow_mut()
            .push(Finding::new(severity, rule, path, message));
    }

    fn list(&mut self, mut infos: Vec<ZipInfo>) {
        let limits = self.limits;
        let mut total = 0;
        if infos.len() > limits.max_entries {
            let message = format!(
                "zip has {} entries; only the first {} were scanned",
                infos.len(),
                limits.max_entries
            );
            self.issue(Severity::Warning, "zip-too-many-entries", ".", message);
            infos.truncate(limits.max_entries);
        }
        for info in infos {
            if info.name.ends_with(['/', '\\']) {
                continue;
            }
            let Some(path) = normalize_zip_path(&info.name) else {
                let message = "entry path leaves the extraction folder (absolute or '..'). \
                               Some unzip tools would write it outside the project.";
                self.issue(
                    Severity::Critical,
                    "zip-unsafe-path",
                    &info.name,
                    message.into(),
                );
                continue;
            };
            if info.encrypted {
                let message = "not scanned: entry is password-protected";
                self.issue(Severity::Warning, "zip-encrypted", &path, message.into());
                continue;
            }
            if info.size > limits.max_file_size {
                self.issues.borrow_mut().push(too_large(&path, info.size));
                continue;
            }
            let packed = info.compressed.max(1);
            if info.size > RATIO_CHECK_MIN_SIZE
                && info.size as f64 > limits.max_ratio * packed as f64
            {
                let message = format!(
                    "not scanned: compresses {}:1, over the ratio limit",
                    info.size / packed
                );
                self.issue(Severity::Warning, "zip-bomb", &path, message);
                continue;
            }
            total += info.size;
            if total > limits.max_total_size {
                let message = "stopped here: the zip's total unpacked size is over the limit";
                self.issue(Severity::Warning, "zip-too-large", &path, message.into());
                break;
            }
            if self.infos.contains_key(&path) {
                let message = "zip has this path more than once; scanning the last copy";
                self.issue(
                    Severity::Warning,
                    "zip-duplicate-entry",
                    &path,
                    message.into(),
                );
            }
            if info.mode & 0o170000 == 0o120000 {
                if let Some(target) = self.read_info(&path, &info, 4096) {
                    let link = pystr::decode(&target);
                    // In a folder this is normal (.venv/bin/python). In a zip,
                    // extracting a later entry through the link writes outside.
                    if escapes_root(&path, &link) {
                        let message = format!(
                            "symlink points outside the project, to {}. \
                             Some unzip tools write later entries through it.",
                            pystr::repr(&link)
                        );
                        self.issue(Severity::Critical, "symlink-escape", &path, message);
                    }
                    self.entries.insert(path.clone(), Entry::symlink(link));
                }
            } else {
                self.entries
                    .insert(path.clone(), Entry::file(Some(info.size)));
            }
            self.infos.insert(path, info);
        }
    }

    fn read_info(&self, path: &str, info: &ZipInfo, limit: u64) -> Option<Vec<u8>> {
        match self.unpack(info, limit) {
            Err(why) => {
                self.issues.borrow_mut().push(unreadable(path, why));
                None
            }
            Ok(data) if data.len() as u64 > limit => {
                // The header lied about the size.
                let message = "not scanned: unpacks past its size".to_string();
                self.issue(Severity::Warning, "zip-bomb", path, message);
                None
            }
            Ok(data) => Some(data),
        }
    }

    fn unpack(&self, info: &ZipInfo, limit: u64) -> Result<Vec<u8>, String> {
        let entry = self.archive.get_entry(info.at).map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        let raw = entry.reader();
        let read = if info.method == CompressionMethod::STORE {
            raw.take(limit + 1).read_to_end(&mut data)
        } else if info.method == CompressionMethod::DEFLATE {
            flate2::read::DeflateDecoder::new(raw)
                .take(limit + 1)
                .read_to_end(&mut data)
        } else {
            return Err("That compression method is not supported".into());
        };
        read.map_err(|e| e.to_string())?;
        if data.len() as u64 <= limit && rawzip::crc32(&data) != info.crc {
            return Err(format!("Bad CRC-32 for file {}", pystr::repr(&info.name)));
        }
        Ok(data)
    }
}

impl<R: ReaderAt> FileTree for ZipTree<R> {
    fn entries(&self) -> &Entries {
        &self.entries
    }

    fn issues(&self) -> Vec<Finding> {
        self.issues.borrow().clone()
    }

    fn read(&self, path: &str) -> Option<Vec<u8>> {
        let info = self.infos.get(path)?;
        if !self.entries.get(path)?.is_file() {
            return None;
        }
        self.read_info(path, info, info.size)
    }
}

/// Turn a zip entry name into a clean relative path, or None if unsafe.
fn normalize_zip_path(name: &str) -> Option<String> {
    let name = name.replace('\\', "/");
    if name.starts_with('/') || has_drive(&name) {
        return None;
    }
    let parts: Vec<&str> = name
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return None;
    }
    Some(parts.join("/"))
}

const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐\
                     └┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

fn cp437(byte: u8) -> char {
    if byte < 0x80 {
        return byte as char;
    }
    CP437
        .chars()
        .nth(byte as usize - 0x80)
        .unwrap_or('\u{fffd}')
}

/// Open a folder or zip, or say why it's neither.
pub fn open_tree(target: &Path, limits: Limits) -> Result<Box<dyn FileTree>, String> {
    let shown = target.display();
    if target.is_symlink() {
        return Err(format!("{shown} is a symlink; pass the real path"));
    }
    if target.is_dir() {
        return Ok(Box::new(DirTree::new(target, limits)));
    }
    if target.is_file() {
        let file = File::open(target).map_err(|e| format!("{shown}: {e}"))?;
        let mut buffer = vec![0; rawzip::RECOMMENDED_BUFFER_SIZE];
        let archive = ZipArchive::from_file(file, &mut buffer)
            .map_err(|_| format!("{shown} is not a folder or a zip file"))?;
        let tree = ZipTree::new(archive, limits).map_err(|e| format!("{shown}: {e}"))?;
        return Ok(Box::new(tree));
    }
    Err(format!("{shown} does not exist"))
}
