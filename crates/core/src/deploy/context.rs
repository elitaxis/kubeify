//! Build contexts uploaded by `kubeify build` (decision n88): the archive
//! format and the one extraction policy the control plane (when it
//! receives an upload) and the agent (before anything reaches the build
//! workspace) both apply.
//!
//! An upload is a tar archive, plain, gzip- or zstd-compressed (detected
//! from its first bytes). [`walk`] reads it as a stream and refuses:
//!
//! - entries other than regular files, directories, symbolic links and
//!   hard links (devices, FIFOs, sparse and continuous files);
//! - absolute paths, `..` components, NUL or control characters, paths
//!   longer than [`MAX_PATH_BYTES`] or deeper than [`MAX_DEPTH`];
//! - the same path twice, and any entry beneath a symbolic link of the
//!   archive (so every entry lands where its path says);
//! - symbolic links whose target is absolute, or is not "some `..`, then
//!   plain names" staying inside the root from the link's own directory
//!   (with the two rules above, no chain of links can lead outside);
//! - hard links to anything but an earlier regular file of the archive;
//! - more than [`Limits::max_files`] entries or more than
//!   [`Limits::max_unpacked_bytes`] of file content (and a decompressed
//!   stream far beyond that: a decompression bomb);
//! - more than [`Limits::max_path_bytes`] of entry paths held at once
//!   (each path is kept once, with its kind, to check duplicates, links
//!   and hard links: [`DEFAULT_MAX_PATH_BYTES`] by default);
//! - metadata entries (GNU long names and links, PAX headers) larger than
//!   [`MAX_METADATA_ENTRY_BYTES`] (checked from the raw header before any
//!   of it is read), or two of a kind for one entry, so at most a few of
//!   them are ever held in memory.
//!
//! The format is detected from the first bytes however the upload is
//! split; after the archive's end the rest of the input (padding, a
//! compression trailer) is read to its end, still under the caps.
//!
//! With an output builder, [`walk`] re-writes what it accepted as a plain
//! tar with normalized headers (owner 0:0, modes 0644/0755/0777, no
//! set-id bits), which is all the agent ever unpacks.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};

/// Agent capability: `BuildImage.context` (an uploaded build context
/// fetched with `AgentControl.FetchBuildContext`) instead of a Git source.
pub const CAPABILITY: &str = "build_context_upload";
/// Agent capability: a build with `BuildImage.context` runs on a BuildKit
/// daemon of its own (state, cache mounts, socket and network), removed
/// when the build ends (n88, council round 2).
pub const EPHEMERAL_CAPABILITY: &str = "build_context_ephemeral_builder";
/// Default cap of an uploaded (compressed) context (`deploy.build_context_max_bytes`).
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024;
/// Default cap of the unpacked file content of a context.
pub const DEFAULT_MAX_UNPACKED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default cap of the entries (files, directories, links) of a context.
pub const DEFAULT_MAX_FILES: u64 = 200_000;
/// Default cap of the memory the entry paths of one context may take while
/// it is checked (paths plus [`PATH_ENTRY_OVERHEAD`] each): 200 000 paths of
/// 4 KiB would otherwise hold about 800 MiB per check.
pub const DEFAULT_MAX_PATH_BYTES: u64 = 64 * 1024 * 1024;
/// What each remembered path costs on top of its bytes (the map entry).
pub const PATH_ENTRY_OVERHEAD: u64 = 64;
/// Longest entry path (bytes).
pub const MAX_PATH_BYTES: usize = 4096;
/// Longest path component (bytes).
pub const MAX_NAME_BYTES: usize = 255;
/// Deepest entry path (components).
pub const MAX_DEPTH: usize = 128;
/// Largest metadata entry (a GNU long name or long link, a PAX extended or
/// global header): paths are at most [`MAX_PATH_BYTES`], so this is ample.
pub const MAX_METADATA_ENTRY_BYTES: u64 = 64 * 1024;
/// Bytes the format detection needs (a tar header's `ustar` magic).
const DETECT_BYTES: usize = 262;
/// Media type of a plain tar upload.
pub const TAR: &str = "application/x-tar";
/// Media type of a gzip-compressed upload.
pub const TAR_GZIP: &str = "application/gzip";
/// Media type of a zstd-compressed upload.
pub const TAR_ZSTD: &str = "application/zstd";

/// How an upload is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// A plain tar archive.
    None,
    /// gzip.
    Gzip,
    /// Zstandard.
    Zstd,
}

impl Compression {
    /// Detects the compression from the first bytes of an upload (`None`
    /// when they are neither gzip, zstd nor a tar header).
    #[must_use]
    pub fn detect(head: &[u8]) -> Option<Self> {
        if head.starts_with(&[0x1f, 0x8b]) {
            Some(Self::Gzip)
        } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Some(Self::Zstd)
        } else if head.len() >= 262 && &head[257..262] == b"ustar" {
            Some(Self::None)
        } else {
            None
        }
    }

    /// Stable name (stored).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    /// Parses a stable name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "none" => Self::None,
            "gzip" => Self::Gzip,
            "zstd" => Self::Zstd,
            _ => return None,
        })
    }
}

/// Caps of one context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most bytes of file content.
    pub max_unpacked_bytes: u64,
    /// Most entries.
    pub max_files: u64,
    /// Most bytes of entry paths remembered at once (see
    /// [`DEFAULT_MAX_PATH_BYTES`]).
    pub max_path_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_unpacked_bytes: DEFAULT_MAX_UNPACKED_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_path_bytes: DEFAULT_MAX_PATH_BYTES,
        }
    }
}

/// What an accepted context holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Compression of the archive.
    pub compression: Option<Compression>,
    /// Regular files (hard links included).
    pub files: u64,
    /// Directories.
    pub dirs: u64,
    /// Symbolic links.
    pub symlinks: u64,
    /// Bytes of file content.
    pub unpacked_bytes: u64,
}

impl Stats {
    /// Every entry.
    #[must_use]
    pub const fn entries(&self) -> u64 {
        self.files + self.dirs + self.symlinks
    }
}

/// Why a context was refused. Messages name the entry (never content).
#[derive(Debug, thiserror::Error)]
pub enum ContextError {
    /// Not a (compressed) tar archive, or a damaged one.
    #[error("Upload the build files as a valid tar archive. Details: {0}")]
    Malformed(String),
    /// An entry path that is absolute, has `..`, control characters or is
    /// too long or deep.
    #[error("The build files contain an unsafe path {path:?}. Details: {reason}")]
    PathInvalid {
        /// The path (lossy, shortened).
        path: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A link that leads outside the context, or a hard link to something
    /// that is not an earlier file.
    #[error("The build files contain a link {path:?} that {reason}.")]
    LinkInvalid {
        /// The link's path.
        path: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// A device, FIFO or other special entry.
    #[error("Remove {path:?} ({kind}). Only files, folders and links are allowed.")]
    EntryType {
        /// The entry's path.
        path: String,
        /// Its kind.
        kind: &'static str,
    },
    /// Too many entries.
    #[error("Upload at most {0} files and folders.")]
    TooManyFiles(u64),
    /// Too much content.
    #[error(
        "The build files exceed {0} bytes when unpacked. Exclude unnecessary files in .dockerignore."
    )]
    TooLarge(u64),
    /// Its paths take more than the path budget.
    #[error("The file paths exceed {0} bytes. Shorten them or exclude files in .dockerignore.")]
    PathsTooLarge(u64),
    /// Writing the normalized archive failed (the reader went away).
    #[error("Kubeify couldn’t save the build files. Details: {0}")]
    Write(String),
}

impl ContextError {
    /// Stable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "context_malformed",
            Self::PathInvalid { .. } => "context_path_invalid",
            Self::LinkInvalid { .. } => "context_link_invalid",
            Self::EntryType { .. } => "context_entry_type",
            Self::TooManyFiles(_) => "context_too_many_files",
            Self::TooLarge(_) => "context_too_large",
            Self::PathsTooLarge(_) => "context_paths_too_large",
            Self::Write(_) => "context_write_failed",
        }
    }
}

fn shown(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).chars().take(200).collect()
}

/// Normalizes an entry path: relative, `.` components dropped, no `..`,
/// no NUL or control characters, valid UTF-8, within the length and depth
/// caps. `Ok(None)` for the root itself (`./`).
///
/// # Errors
/// [`ContextError::PathInvalid`].
pub fn normalize_path(raw: &[u8]) -> Result<Option<String>, ContextError> {
    let bad = |reason| ContextError::PathInvalid {
        path: shown(raw),
        reason,
    };
    let s = std::str::from_utf8(raw).map_err(|_| bad("it is not UTF-8"))?;
    if s.starts_with('/') {
        return Err(bad("it is absolute"));
    }
    if s.chars().any(char::is_control) {
        return Err(bad("it has control characters"));
    }
    if s.len() > MAX_PATH_BYTES {
        return Err(bad("it is too long"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in s.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(bad("it has a '..' component")),
            c if c.len() > MAX_NAME_BYTES => return Err(bad("a component is too long")),
            c => parts.push(c),
        }
    }
    if parts.len() > MAX_DEPTH {
        return Err(bad("it is too deep"));
    }
    Ok((!parts.is_empty()).then(|| parts.join("/")))
}

/// Checks a symbolic link's target: relative, some leading `..` then only
/// plain names, and the `..` never climbing above the root from the link's
/// directory. Returns the target normalized (`.` components dropped).
///
/// # Errors
/// [`ContextError::LinkInvalid`].
pub fn check_symlink_target(path: &str, raw: &[u8]) -> Result<String, ContextError> {
    let bad = |reason| ContextError::LinkInvalid {
        path: path.chars().take(200).collect(),
        reason,
    };
    let t = std::str::from_utf8(raw).map_err(|_| bad("has a target that is not UTF-8"))?;
    if t.is_empty() {
        return Err(bad("has an empty target"));
    }
    if t.starts_with('/') {
        return Err(bad("points to an absolute path"));
    }
    if t.chars().any(char::is_control) || t.len() > MAX_PATH_BYTES {
        return Err(bad("has an unusable target"));
    }
    let depth = path.split('/').count() - 1;
    let mut ups = 0_usize;
    let mut names: Vec<&str> = Vec::new();
    for c in t.split('/') {
        match c {
            "" | "." => {}
            ".." if names.is_empty() => ups += 1,
            ".." => return Err(bad("has a target with '..' after a name")),
            c => names.push(c),
        }
    }
    if ups > depth {
        return Err(bad("points outside the folder to build from"));
    }
    let mut out: Vec<&str> = std::iter::repeat_n("..", ups).collect();
    out.extend(names);
    Ok(if out.is_empty() {
        ".".to_owned()
    } else {
        out.join("/")
    })
}

/// A reader that fails once more than `limit` bytes went through it.
struct Capped<R> {
    inner: R,
    left: u64,
    hit: bool,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let n64 = n as u64;
        if n64 > self.left {
            self.hit = true;
            return Err(std::io::Error::other("decompressed stream too large"));
        }
        self.left -= n64;
        Ok(n)
    }
}

fn kind_name(t: tar::EntryType) -> &'static str {
    match t {
        tar::EntryType::Char => "character device",
        tar::EntryType::Block => "block device",
        tar::EntryType::Fifo => "FIFO",
        tar::EntryType::Continuous => "contiguous file",
        tar::EntryType::GNUSparse => "sparse file",
        _ => "special entry",
    }
}

/// Reads (and with `out`, re-writes) a context archive under the policy
/// above. Returns what it holds.
///
/// # Errors
/// A [`ContextError`] for the first refused entry, a damaged archive or a
/// cap; [`ContextError::Write`] when `out` fails.
pub fn walk<R: Read, W: Write>(
    mut input: R,
    limits: &Limits,
    mut out: Option<&mut tar::Builder<W>>,
) -> Result<Stats, ContextError> {
    // The prefix detection needs, however the input arrives split (an
    // upload comes in pieces of any size); then replayed into the decoder.
    let mut head = Vec::with_capacity(DETECT_BYTES);
    let mut piece = [0_u8; DETECT_BYTES];
    while head.len() < DETECT_BYTES {
        match input.read(&mut piece[..DETECT_BYTES - head.len()]) {
            Ok(0) => break,
            Ok(n) => head.extend_from_slice(&piece[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ContextError::Malformed(e.to_string())),
        }
    }
    let compression = Compression::detect(&head).ok_or_else(|| {
        ContextError::Malformed("expected a tar, tar.gz or tar.zst archive".to_owned())
    })?;
    let buffered = BufReader::with_capacity(64 * 1024, std::io::Cursor::new(head).chain(input));
    // Headers, padding and long names on top of the content.
    let stream_cap = limits
        .max_unpacked_bytes
        .saturating_add(limits.max_files.saturating_mul(3 * 512))
        .saturating_add(1024 * 1024);
    let decoded: Box<dyn Read + '_> = match compression {
        Compression::None => Box::new(buffered),
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(buffered)),
        Compression::Zstd => {
            let mut d = zstd::stream::read::Decoder::with_buffer(buffered)
                .map_err(|e| ContextError::Malformed(e.to_string()))?;
            // At most a 128 MiB window (zstd's default for decoders).
            d.window_log_max(27)
                .map_err(|e| ContextError::Malformed(e.to_string()))?;
            Box::new(d)
        }
    };
    let mut capped = Capped {
        inner: decoded,
        left: stream_cap,
        hit: false,
    };
    let result = walk_tar(&mut capped, limits, &mut out, compression).and_then(|stats| {
        // After the archive's end: the rest (tar padding, the compression
        // trailer, later frames) is read to the end, under the same cap,
        // so the sender is never cut off and a damaged trailer is caught.
        std::io::copy(&mut capped, &mut std::io::sink())
            .map_err(|e| ContextError::Malformed(e.to_string()))?;
        Ok(stats)
    });
    match result {
        Err(ContextError::Malformed(_)) if capped.hit => {
            Err(ContextError::TooLarge(limits.max_unpacked_bytes))
        }
        r => r,
    }
}

/// Metadata entries that describe the next entry (n88 × tar 0.4: read
/// here, in raw mode, with a size cap, instead of by the tar crate, which
/// buffers them whole).
#[derive(Default)]
struct Pending {
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
    pax_path: Option<Vec<u8>>,
    pax_link: Option<Vec<u8>>,
    pax_size: Option<u64>,
    any: bool,
}

/// Reads one metadata entry of `size` bytes (its header's), refusing one
/// beyond [`MAX_METADATA_ENTRY_BYTES`] before reading any of it.
fn read_metadata<R: Read>(entry: &mut R, size: u64, what: &str) -> Result<Vec<u8>, ContextError> {
    if size > MAX_METADATA_ENTRY_BYTES {
        return Err(ContextError::Malformed(format!(
            "a {what} of {size} bytes (at most {MAX_METADATA_ENTRY_BYTES})"
        )));
    }
    let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    entry
        .take(size)
        .read_to_end(&mut buf)
        .map_err(|e| ContextError::Malformed(e.to_string()))?;
    if buf.len() as u64 != size {
        return Err(ContextError::Malformed(format!("a {what} is truncated")));
    }
    Ok(buf)
}

/// A GNU long name or link: NUL-terminated.
fn strip_nul(mut v: Vec<u8>) -> Vec<u8> {
    while v.last() == Some(&0) {
        v.pop();
    }
    v
}

/// One PAX record: key and value.
type PaxRecord<'a> = (&'a [u8], &'a [u8]);

/// The records (`<len> <key>=<value>\n`) of a PAX extended header.
fn pax_records(data: &[u8]) -> Result<Vec<PaxRecord<'_>>, ContextError> {
    let bad = || ContextError::Malformed("a damaged PAX header".to_owned());
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() && !rest.iter().all(|b| *b == 0) {
        let sp = rest.iter().position(|b| *b == b' ').ok_or_else(bad)?;
        let len: usize = std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|n| n.parse().ok())
            .ok_or_else(bad)?;
        if len <= sp + 1 || len > rest.len() || rest[len - 1] != b'\n' {
            return Err(bad());
        }
        let record = &rest[sp + 1..len - 1];
        let eq = record.iter().position(|b| *b == b'=').ok_or_else(bad)?;
        out.push((&record[..eq], &record[eq + 1..]));
        rest = &rest[len..];
    }
    Ok(out)
}

impl Pending {
    /// Takes a metadata entry. `Ok(false)`: `kind` is a real entry.
    fn take<R: Read>(
        &mut self,
        kind: tar::EntryType,
        entry: &mut R,
        size: u64,
    ) -> Result<bool, ContextError> {
        let twice = |what: &str| {
            ContextError::Malformed(format!("two {what}s for one entry of the archive"))
        };
        match kind {
            tar::EntryType::GNULongName => {
                let v = strip_nul(read_metadata(entry, size, "long name")?);
                if self.long_name.replace(v).is_some() {
                    return Err(twice("long name"));
                }
            }
            tar::EntryType::GNULongLink => {
                let v = strip_nul(read_metadata(entry, size, "long link")?);
                if self.long_link.replace(v).is_some() {
                    return Err(twice("long link"));
                }
            }
            tar::EntryType::XHeader => {
                if self.pax_path.is_some() || self.pax_link.is_some() || self.pax_size.is_some() {
                    return Err(twice("PAX header"));
                }
                let data = read_metadata(entry, size, "PAX header")?;
                for (k, v) in pax_records(&data)? {
                    match k {
                        b"path" => self.pax_path = Some(v.to_vec()),
                        b"linkpath" => self.pax_link = Some(v.to_vec()),
                        b"size" => {
                            self.pax_size = Some(
                                std::str::from_utf8(v)
                                    .ok()
                                    .and_then(|n| n.parse().ok())
                                    .ok_or_else(|| {
                                        ContextError::Malformed("a damaged PAX size".to_owned())
                                    })?,
                            );
                        }
                        k if k.starts_with(b"GNU.sparse.") => {
                            return Err(ContextError::EntryType {
                                path: "(PAX)".to_owned(),
                                kind: "sparse file",
                            });
                        }
                        _ => {}
                    }
                }
            }
            // Global: nothing of it applies here (read and dropped).
            tar::EntryType::XGlobalHeader => {
                read_metadata(entry, size, "PAX global header")?;
                return Ok(true);
            }
            _ => return Ok(false),
        }
        self.any = true;
        Ok(true)
    }
}

#[allow(clippy::too_many_lines)]
fn walk_tar<R: Read, W: Write>(
    input: &mut R,
    limits: &Limits,
    out: &mut Option<&mut tar::Builder<W>>,
    compression: Compression,
) -> Result<Stats, ContextError> {
    let malformed = |e: std::io::Error| ContextError::Malformed(e.to_string());
    let write = |e: std::io::Error| ContextError::Write(e.to_string());
    let mut stats = Stats {
        compression: Some(compression),
        ..Stats::default()
    };
    // Every path once, with its kind (duplicates, entries beneath links,
    // hard link targets), within the path budget.
    let mut seen: HashMap<String, Seen> = HashMap::new();
    let mut path_bytes: u64 = 0;
    let mut archive = tar::Archive::new(input);
    // Raw: long names, long links and PAX headers come as entries of their
    // own, read here under a size cap (`Pending`).
    let mut pending = Pending::default();
    for entry in archive.entries().map_err(malformed)?.raw(true) {
        let mut entry = entry.map_err(malformed)?;
        let kind = entry.header().entry_type();
        let size = entry.size();
        if pending.take(kind, &mut entry, size)? {
            continue;
        }
        let meta = std::mem::take(&mut pending);
        if meta.pax_size.is_some_and(|n| n != size) {
            return Err(ContextError::Malformed(
                "a PAX size that differs from its entry's header".to_owned(),
            ));
        }
        let raw = meta
            .pax_path
            .or(meta.long_name)
            .unwrap_or_else(|| entry.header().path_bytes().into_owned());
        let link_raw = meta.pax_link.or(meta.long_link).unwrap_or_else(|| {
            entry
                .header()
                .link_name_bytes()
                .map(std::borrow::Cow::into_owned)
                .unwrap_or_default()
        });
        let Some(path) = normalize_path(&raw)? else {
            // The root (`./`): nothing to create.
            if kind.is_dir() {
                continue;
            }
            return Err(ContextError::PathInvalid {
                path: shown(&raw),
                reason: "it names the root as a file",
            });
        };
        if seen.contains_key(&path) {
            return Err(ContextError::PathInvalid {
                path,
                reason: "it appears twice",
            });
        }
        // Nothing beneath a link of the archive.
        let mut prefix = String::new();
        for c in path.split('/') {
            if !prefix.is_empty() {
                if seen.get(&prefix) == Some(&Seen::Link) {
                    return Err(ContextError::LinkInvalid {
                        path: prefix,
                        reason: "has entries beneath it",
                    });
                }
                prefix.push('/');
            }
            prefix.push_str(c);
        }
        if stats.entries() >= limits.max_files {
            return Err(ContextError::TooManyFiles(limits.max_files));
        }
        path_bytes = path_bytes.saturating_add(path.len() as u64 + PATH_ENTRY_OVERHEAD);
        if path_bytes > limits.max_path_bytes {
            return Err(ContextError::PathsTooLarge(limits.max_path_bytes));
        }
        let remembered = match kind {
            tar::EntryType::Directory => Seen::Dir,
            tar::EntryType::Symlink => Seen::Link,
            _ => Seen::File,
        };
        let mtime = entry.header().mtime().unwrap_or(0);
        let mode = entry.header().mode().unwrap_or(0o644);
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(mtime);
        match kind {
            tar::EntryType::Regular => {
                let size = entry.size();
                if stats.unpacked_bytes.saturating_add(size) > limits.max_unpacked_bytes {
                    return Err(ContextError::TooLarge(limits.max_unpacked_bytes));
                }
                stats.unpacked_bytes += size;
                stats.files += 1;
                match out.as_deref_mut() {
                    Some(b) => {
                        header.set_entry_type(tar::EntryType::Regular);
                        header.set_mode(if mode & 0o111 != 0 { 0o755 } else { 0o644 });
                        header.set_size(size);
                        // Read and write in pieces: a short entry is a
                        // damaged archive, not a write failure.
                        let mut body = ReadAll {
                            inner: &mut entry,
                            failed: None,
                        };
                        let r = b.append_data(&mut header, &path, &mut body);
                        if let Some(e) = body.failed {
                            return Err(ContextError::Malformed(e));
                        }
                        r.map_err(write)?;
                    }
                    None => {
                        let copied =
                            std::io::copy(&mut entry, &mut std::io::sink()).map_err(malformed)?;
                        if copied != size {
                            return Err(ContextError::Malformed(format!("{path} is truncated")));
                        }
                    }
                }
            }
            tar::EntryType::Directory => {
                stats.dirs += 1;
                if let Some(b) = out.as_deref_mut() {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_mode(0o755);
                    header.set_size(0);
                    b.append_data(&mut header, format!("{path}/"), std::io::empty())
                        .map_err(write)?;
                }
            }
            tar::EntryType::Symlink => {
                let target = check_symlink_target(&path, &link_raw)?;
                stats.symlinks += 1;
                if let Some(b) = out.as_deref_mut() {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_mode(0o777);
                    header.set_size(0);
                    b.append_link(&mut header, &path, &target).map_err(write)?;
                }
            }
            tar::EntryType::Link => {
                let target = normalize_path(&link_raw)
                    .ok()
                    .flatten()
                    .filter(|t| seen.get(t) == Some(&Seen::File))
                    .ok_or_else(|| ContextError::LinkInvalid {
                        path: path.clone(),
                        reason: "is a hard link to something other than an earlier file of the context",
                    })?;
                stats.files += 1;
                if let Some(b) = out.as_deref_mut() {
                    header.set_entry_type(tar::EntryType::Link);
                    header.set_mode(0o644);
                    header.set_size(0);
                    b.append_link(&mut header, &path, &target).map_err(write)?;
                }
            }
            other => {
                return Err(ContextError::EntryType {
                    path,
                    kind: kind_name(other),
                });
            }
        }
        seen.insert(path, remembered);
    }
    if pending.any {
        return Err(ContextError::Malformed(
            "the archive ends with metadata for an entry it does not have".to_owned(),
        ));
    }
    if let Some(b) = out.as_deref_mut() {
        b.finish().map_err(write)?;
    }
    Ok(stats)
}

/// What a path of the archive is (each path is remembered once).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// A regular file or a hard link (a hard link may point to it).
    File,
    /// A directory.
    Dir,
    /// A symbolic link (nothing may be beneath it).
    Link,
}

/// Reads an entry for the output builder, remembering a read failure
/// (the builder would report it as its own).
struct ReadAll<'a, R> {
    inner: &'a mut R,
    failed: Option<String>,
}

impl<R: Read> Read for ReadAll<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.inner.read(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                self.failed = Some(e.to_string());
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// A raw tar with exactly these entries (no sanitizing of our own):
    /// (path, type, link target, content).
    fn raw_tar(entries: &[(&str, tar::EntryType, &str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, kind, link, data) in entries {
            let mut h = tar::Header::new_old();
            // Write the name bytes directly: `set_path` refuses `..`.
            let name = path.as_bytes();
            h.as_old_mut().name[..name.len()].copy_from_slice(name);
            if !link.is_empty() {
                let l = link.as_bytes();
                h.as_old_mut().linkname[..l.len()].copy_from_slice(l);
            }
            h.set_entry_type(*kind);
            h.set_size(data.len() as u64);
            h.set_mode(0o4755);
            h.set_uid(1000);
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(data);
            let pad = (512 - data.len() % 512) % 512;
            out.extend(std::iter::repeat_n(0_u8, pad));
        }
        out.extend([0_u8; 1024]);
        out
    }

    fn ustar(entries: &[(&str, tar::EntryType, &str, &[u8])]) -> Vec<u8> {
        // `Header::new_old` has no ustar magic: rebuild with GNU headers.
        let mut out = Vec::new();
        for (path, kind, link, data) in entries {
            let mut h = tar::Header::new_gnu();
            let name = path.as_bytes();
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            if !link.is_empty() {
                let l = link.as_bytes();
                h.as_gnu_mut().unwrap().linkname[..l.len()].copy_from_slice(l);
            }
            h.set_entry_type(*kind);
            h.set_size(data.len() as u64);
            h.set_mode(0o4755);
            h.set_uid(1000);
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(data);
            let pad = (512 - data.len() % 512) % 512;
            out.extend(std::iter::repeat_n(0_u8, pad));
        }
        out.extend([0_u8; 1024]);
        out
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn check(data: &[u8]) -> Result<Stats, ContextError> {
        walk::<_, Vec<u8>>(data, &Limits::default(), None)
    }

    use tar::EntryType as T;

    /// Gives out at most `n` bytes per read, and counts what was read.
    struct Trickle<'a> {
        data: &'a [u8],
        n: usize,
        read: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let k = self.n.min(buf.len()).min(self.data.len() - self.read);
            buf[..k].copy_from_slice(&self.data[self.read..self.read + k]);
            self.read += k;
            Ok(k)
        }
    }

    fn meta_header(kind: tar::EntryType, size: u64) -> Vec<u8> {
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
        h.set_entry_type(kind);
        h.set_size(size);
        h.set_mode(0o644);
        h.set_cksum();
        h.as_bytes().to_vec()
    }

    fn padded(mut v: Vec<u8>) -> Vec<u8> {
        let pad = (512 - v.len() % 512) % 512;
        v.extend(std::iter::repeat_n(0_u8, pad));
        v
    }

    #[test]
    fn detection_does_not_depend_on_how_the_input_is_split() {
        let tar = ustar(&[("Dockerfile", T::Regular, "", b"FROM scratch\n")]);
        for data in [
            tar.clone(),
            gz(&tar),
            zstd::encode_all(&tar[..], 1).unwrap(),
        ] {
            for n in [1, 3, 100] {
                let mut r = Trickle {
                    data: &data,
                    n,
                    read: 0,
                };
                let stats = walk::<_, Vec<u8>>(&mut r, &Limits::default(), None).unwrap();
                assert_eq!(stats.files, 1);
            }
        }
    }

    #[test]
    fn the_input_is_read_to_its_end_after_the_archive() {
        // Record padding (tar writes 10 KiB records) and a gzip trailer in
        // a later read: consumed, not cut off.
        let mut tar = ustar(&[("Dockerfile", T::Regular, "", b"FROM scratch\n")]);
        tar.extend([0_u8; 10240]);
        for data in [tar.clone(), gz(&tar)] {
            let mut r = Trickle {
                data: &data,
                n: 700,
                read: 0,
            };
            walk::<_, Vec<u8>>(&mut r, &Limits::default(), None).unwrap();
            assert_eq!(r.read, data.len());
        }
    }

    #[test]
    fn paths_are_held_once_within_a_budget() {
        let names: Vec<String> = (0..20).map(|i| format!("dir/file-{i:04}")).collect();
        let refs: Vec<(&str, T, &str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), T::Regular, "", &b"x"[..]))
            .collect();
        let tar = ustar(&refs);
        // 20 paths of 13 bytes plus the overhead each.
        let need = 20 * (13 + PATH_ENTRY_OVERHEAD);
        let fits = Limits {
            max_path_bytes: need,
            ..Limits::default()
        };
        assert_eq!(walk::<_, Vec<u8>>(&tar[..], &fits, None).unwrap().files, 20);
        let tight = Limits {
            max_path_bytes: need - 1,
            ..Limits::default()
        };
        let e = walk::<_, Vec<u8>>(&tar[..], &tight, None).unwrap_err();
        assert_eq!(e.code(), "context_paths_too_large");
        // Kinds still work from the one map: a hard link to a directory
        // and an entry beneath a link are refused.
        let tar = ustar(&[("d/", T::Directory, "", b""), ("h", T::Link, "d", b"")]);
        assert_eq!(check(&tar).unwrap_err().code(), "context_link_invalid");
        let tar = ustar(&[("l", T::Symlink, ".", b""), ("l/x", T::Regular, "", b"x")]);
        assert_eq!(check(&tar).unwrap_err().code(), "context_link_invalid");
        assert!(Limits::default().max_path_bytes == DEFAULT_MAX_PATH_BYTES);
    }

    #[test]
    fn metadata_entries_are_capped_before_they_are_read() {
        // A long name claiming 1 GiB, with no data at all: refused from
        // its header (the tar crate would buffer it whole first).
        let mut data = meta_header(T::GNULongName, 1 << 30);
        data.extend([0_u8; 1024]);
        let e = check(&data).unwrap_err();
        assert_eq!(e.code(), "context_malformed");
        assert!(e.to_string().contains("at most 65536"), "{e}");
        let mut data = meta_header(T::XHeader, MAX_METADATA_ENTRY_BYTES + 1);
        data.extend([0_u8; 1024]);
        assert!(check(&data).unwrap_err().to_string().contains("PAX header"));
        // Two long names for one entry: refused.
        let mut data = meta_header(T::GNULongName, 4);
        data.extend(padded(b"aaa\0".to_vec()));
        data.extend(meta_header(T::GNULongName, 4));
        data.extend(padded(b"bbb\0".to_vec()));
        data.extend(ustar(&[("x", T::Regular, "", b"x")]));
        assert!(
            check(&data)
                .unwrap_err()
                .to_string()
                .contains("two long names")
        );
    }

    #[test]
    fn long_names_and_pax_paths_still_apply() {
        // tar::Builder writes a GNU long name for a long path.
        let long = format!("{}/Dockerfile", "d".repeat(150));
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        h.set_mode(0o644);
        b.append_data(&mut h, &long, &b"x"[..]).unwrap();
        let data = b.into_inner().unwrap();
        let mut out = tar::Builder::new(Vec::new());
        walk(&data[..], &Limits::default(), Some(&mut out)).unwrap();
        let written = out.into_inner().unwrap();
        let mut a = tar::Archive::new(&written[..]);
        let names: Vec<String> = a
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [long]);
        // A PAX path wins over the header's name, and is checked.
        let pax = |path: &str| {
            let rec = {
                let body = format!(" path={path}\n");
                let mut len = body.len() + 1;
                while len.to_string().len() + body.len() != len {
                    len = len.to_string().len() + body.len();
                }
                format!("{len}{body}")
            };
            let mut data = meta_header(T::XHeader, rec.len() as u64);
            data.extend(padded(rec.into_bytes()));
            data.extend(ustar(&[("short", T::Regular, "", b"x")]));
            data
        };
        let stats = check(&pax("from-pax/file")).unwrap();
        assert_eq!(stats.files, 1);
        assert_eq!(
            check(&pax("../escape")).unwrap_err().code(),
            "context_path_invalid"
        );
    }

    #[test]
    fn detects_compression() {
        assert_eq!(Compression::detect(&gz(b"x")), Some(Compression::Gzip));
        assert_eq!(
            Compression::detect(&zstd::encode_all(&b"x"[..], 1).unwrap()),
            Some(Compression::Zstd)
        );
        assert_eq!(
            Compression::detect(&ustar(&[("a", T::Regular, "", b"x")])),
            Some(Compression::None)
        );
        assert_eq!(Compression::detect(b"PK\x03\x04 a zip"), None);
    }

    #[test]
    fn accepts_and_normalizes_a_plain_context() {
        let tar = ustar(&[
            ("./", T::Directory, "", b""),
            ("./Dockerfile", T::Regular, "", b"FROM scratch\n"),
            ("src/", T::Directory, "", b""),
            ("src/run.sh", T::Regular, "", b"#!/bin/sh\n"),
            ("src/link", T::Symlink, "run.sh", b""),
            ("up", T::Symlink, "src/../src", b""),
            ("hard", T::Link, "src/run.sh", b""),
        ]);
        // `up` has '..' after a name: refused.
        assert_eq!(check(&gz(&tar)).unwrap_err().code(), "context_link_invalid");
        let tar = ustar(&[
            ("./", T::Directory, "", b""),
            ("./Dockerfile", T::Regular, "", b"FROM scratch\n"),
            ("src/", T::Directory, "", b""),
            ("src/run.sh", T::Regular, "", b"#!/bin/sh\n"),
            ("src/link", T::Symlink, "../Dockerfile", b""),
            ("hard", T::Link, "src/run.sh", b""),
        ]);
        for data in [
            tar.clone(),
            gz(&tar),
            zstd::encode_all(&tar[..], 3).unwrap(),
        ] {
            let s = check(&data).unwrap();
            assert_eq!((s.files, s.dirs, s.symlinks), (3, 1, 1));
            assert_eq!(s.unpacked_bytes, 23);
        }
        // Re-written: owner 0, no set-id bits, executable kept.
        let mut b = tar::Builder::new(Vec::new());
        walk(&gz(&tar)[..], &Limits::default(), Some(&mut b)).unwrap();
        let clean = b.into_inner().unwrap();
        let mut a = tar::Archive::new(&clean[..]);
        let mut names = Vec::new();
        for e in a.entries().unwrap() {
            let e = e.unwrap();
            let h = e.header();
            assert_eq!(h.uid().unwrap(), 0);
            assert_eq!(h.mode().unwrap() & 0o7000, 0);
            names.push((
                e.path().unwrap().to_string_lossy().into_owned(),
                h.mode().unwrap(),
            ));
        }
        assert!(names.contains(&("Dockerfile".to_owned(), 0o755)));
        assert!(names.contains(&("src/".to_owned(), 0o755)));
        // And the clean archive passes again.
        check(&clean).unwrap();
    }

    #[test]
    fn refuses_traversal_and_absolute_paths() {
        for p in ["../evil", "a/../../evil", "/etc/passwd", "a/\u{1}b"] {
            let tar = raw_tar(&[(p, T::Regular, "", b"x")]);
            // Old-style headers have no magic: compress so detection works.
            let e = check(&gz(&tar)).unwrap_err();
            assert_eq!(e.code(), "context_path_invalid", "{p}: {e}");
        }
    }

    #[test]
    fn refuses_escaping_symlinks() {
        for (path, target) in [
            ("a", "/etc"),
            ("a", ".."),
            ("d/a", "../.."),
            ("d/a", "x/../../.."),
            ("a", ""),
        ] {
            let tar = ustar(&[(path, T::Symlink, target, b"")]);
            let e = check(&tar).unwrap_err();
            assert_eq!(e.code(), "context_link_invalid", "{path} -> {target}: {e}");
        }
        // Inside: fine.
        check(&ustar(&[("d/a", T::Symlink, "..", b"")])).unwrap();
        check(&ustar(&[("d/a", T::Symlink, ".", b"")])).unwrap();
    }

    #[test]
    fn refuses_entries_beneath_a_link_and_duplicates() {
        // `deep -> .` then `deep/x -> ../..` would escape through the link.
        let tar = ustar(&[
            ("deep", T::Symlink, ".", b""),
            ("deep/x", T::Symlink, "..", b""),
        ]);
        assert_eq!(check(&tar).unwrap_err().code(), "context_link_invalid");
        let tar = ustar(&[("a", T::Regular, "", b"1"), ("a", T::Symlink, ".", b"")]);
        assert_eq!(check(&tar).unwrap_err().code(), "context_path_invalid");
    }

    #[test]
    fn refuses_hard_links_outside_and_special_files() {
        for (target, prior) in [
            ("/etc/shadow", false),
            ("../x", false),
            ("missing", false),
            ("dir", true),
        ] {
            let mut entries: Vec<(&str, T, &str, &[u8])> = Vec::new();
            if prior {
                entries.push(("dir/", T::Directory, "", b""));
            }
            entries.push(("h", T::Link, target, b""));
            let e = check(&ustar(&entries)).unwrap_err();
            assert_eq!(e.code(), "context_link_invalid", "{target}: {e}");
        }
        for kind in [T::Char, T::Block, T::Fifo] {
            let e = check(&ustar(&[("dev", kind, "", b"")])).unwrap_err();
            assert_eq!(e.code(), "context_entry_type");
        }
    }

    #[test]
    fn caps_files_and_size() {
        let many: Vec<(String, T, &str, &[u8])> = (0..20)
            .map(|i| (format!("f{i}"), T::Regular, "", &b"x"[..]))
            .collect();
        let refs: Vec<(&str, T, &str, &[u8])> = many
            .iter()
            .map(|(p, t, l, d)| (p.as_str(), *t, *l, *d))
            .collect();
        let tar = ustar(&refs);
        let limits = Limits {
            max_unpacked_bytes: 1 << 20,
            max_files: 10,
            ..Limits::default()
        };
        let e = walk::<_, Vec<u8>>(&tar[..], &limits, None).unwrap_err();
        assert_eq!(e.code(), "context_too_many_files");
        let big = vec![0_u8; 4096];
        let tar = ustar(&[("big", T::Regular, "", &big)]);
        let limits = Limits {
            max_unpacked_bytes: 1000,
            max_files: 10,
            ..Limits::default()
        };
        let e = walk::<_, Vec<u8>>(&gz(&tar)[..], &limits, None).unwrap_err();
        assert_eq!(e.code(), "context_too_large");
    }

    #[test]
    fn a_decompression_bomb_stops_at_the_stream_cap() {
        // 64 MiB of zeros in one gzip "file" that is not even a valid tar
        // after the first header: the cap triggers before it is read.
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let mut h = tar::Header::new_gnu();
        h.set_path("bomb").unwrap();
        h.set_size(64 * 1024 * 1024);
        h.set_cksum();
        e.write_all(h.as_bytes()).unwrap();
        let zeros = vec![0_u8; 1024 * 1024];
        for _ in 0..64 {
            e.write_all(&zeros).unwrap();
        }
        let bomb = e.finish().unwrap();
        assert!(bomb.len() < 1024 * 1024);
        let limits = Limits {
            max_unpacked_bytes: 1024 * 1024,
            max_files: 10,
            ..Limits::default()
        };
        let e = walk::<_, Vec<u8>>(&bomb[..], &limits, None).unwrap_err();
        assert_eq!(e.code(), "context_too_large");
    }

    #[test]
    fn truncated_and_garbage_archives_are_malformed() {
        let tar = gz(&ustar(&[("a", T::Regular, "", &[7_u8; 5000])]));
        let e = check(&tar[..tar.len() / 2]).unwrap_err();
        assert_eq!(e.code(), "context_malformed", "{e}");
        assert_eq!(
            check(b"hello world").unwrap_err().code(),
            "context_malformed"
        );
        assert_eq!(check(b"").unwrap_err().code(), "context_malformed");
    }

    #[test]
    fn long_names_survive() {
        let long = format!("{}/file", "d".repeat(200));
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(1);
        h.set_mode(0o644);
        b.append_data(&mut h, &long, &b"x"[..]).unwrap();
        let data = b.into_inner().unwrap();
        let mut out = tar::Builder::new(Vec::new());
        walk(&data[..], &Limits::default(), Some(&mut out)).unwrap();
        let clean = out.into_inner().unwrap();
        let mut a = tar::Archive::new(&clean[..]);
        let e = a.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(e.path().unwrap().to_string_lossy(), long);
    }

    #[test]
    fn normalizes_paths() {
        assert_eq!(
            normalize_path(b"./a//b/./c").unwrap().as_deref(),
            Some("a/b/c")
        );
        assert_eq!(normalize_path(b"./").unwrap(), None);
        assert!(normalize_path(&[b'a'; 5000]).is_err());
        assert_eq!(
            check_symlink_target("a/b/c", b"../../x/./y").unwrap(),
            "../../x/y"
        );
    }
}
