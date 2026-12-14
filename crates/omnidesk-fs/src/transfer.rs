//! Resumable chunked transfer (`.omnipart` + `blake3`), adaptive LZ4 compression, path guard, and CLIPRDR lazy sync.

use lz4_flex::{compress_prepend_size, decompress_size_prepended};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;
/// `FileTransferComplete { success: true, message }` heartbeat a host sends every few seconds while
/// it hashes a large file before the download offer, so the receiver's idle timeout keeps waiting.
pub const FILE_PREPARING_MARKER: &str = "OMNIDESK_FILE_PREPARING";
/// Interval of [`FILE_PREPARING_MARKER`] heartbeats.
pub const FILE_PREPARING_HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(2);
/// Chunk size for reliable QUIC bulk streams: large writes, few per-chunk hashes and headers.
pub const QUIC_STREAM_CHUNK_SIZE: usize = 256 * 1024;
/// Whole-file hashing block: large enough for `update_rayon` to spread one block across cores.
const HASH_BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// Reads until `buf` is full or the reader is exhausted; returns the bytes read.
fn read_fill(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Streams a reader through BLAKE3 in 4 MiB blocks hashed on all cores, in `O(4 MiB)` RAM.
fn blake3_reader_hex(reader: &mut impl Read) -> Result<String, FsError> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_BLOCK_BYTES];
    loop {
        let n = read_fill(reader, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update_rayon(&buf[..n]);
        if n < buf.len() {
            break;
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Whole-file BLAKE3 digest (hex), streamed and multi-threaded.
pub fn blake3_file_hex(path: &Path) -> Result<String, FsError> {
    blake3_reader_hex(&mut File::open(path)?)
}

/// Positional read that fills `buf` from `offset` without moving a shared cursor.
fn read_full_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let pos = offset + filled as u64;
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::read_at(file, &mut buf[filled..], pos)?;
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_read(file, &mut buf[filled..], pos)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

#[derive(Debug, Error)]
pub enum FsError {
    #[error("unsafe or escaping relative path: {0}")]
    UnsafePath(String),
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("chunk integrity mismatch at index {0}")]
    ChunkHashMismatch(u32),
    #[error("final file blake3 digest mismatch")]
    FileDigestMismatch,
    #[error("decompression failed: {0}")]
    Decompress(String),
    #[error("manifest serialization error: {0}")]
    Manifest(String),
    #[error("{0}")]
    NoAccess(String),
}

const PRECOMPRESSED_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "gz", "tgz", "bz2", "xz", "zst", "lz4", "mp4", "mkv", "webm", "mov", "avi",
    "mp3", "aac", "flac", "ogg", "jpg", "jpeg", "png", "webp", "avif", "gif", "pdf", "iso", "dmg",
    "whl", "deb", "rpm",
];

/// Marks a manifest `relative_path` that names the receiver's destination folder:
/// `"\0odtarget\0{absolute dir}\0{relative path}"`. The NUL bytes make receivers that predate it
/// reject the transfer outright instead of writing it to the wrong place.
const TARGETED_PATH_PREFIX: &str = "\0odtarget\0";

/// Builds a manifest `relative_path` that asks the receiver to write `rel` under `dir`, an
/// absolute folder on the receiving machine.
pub fn encode_targeted_path(dir: &str, rel: &str) -> String {
    format!("{TARGETED_PATH_PREFIX}{dir}\0{rel}")
}

/// Splits a manifest `relative_path` made by [`encode_targeted_path`] into the destination folder
/// and the relative path under it. `None` for an ordinary relative path.
pub fn decode_targeted_path(path: &str) -> Option<(&str, &str)> {
    path.strip_prefix(TARGETED_PATH_PREFIX)?.split_once('\0')
}

/// Target "folder" of a targeted path that means the receiver's paste staging folder: files
/// dropped or pasted into a remote session go there first, then onto the host clipboard.
pub const PASTE_STAGING_TARGET: &str = "?paste";
/// Name of the paste staging folder under the receiver's default root.
const PASTE_STAGING_DIR: &str = ".paste";

/// The paste staging folder under a receiver's default root.
pub fn paste_staging_dir(default_root: &Path) -> PathBuf {
    default_root.join(PASTE_STAGING_DIR)
}

/// Deletes paste staging batches older than `max_age`: once pasted, the host keeps its own copy,
/// and the clipboard rarely holds files that long. Returns how many batches were removed.
pub fn prune_paste_staging(default_root: &Path, max_age: Duration) -> usize {
    let Ok(_scope) = crate::access_scope() else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(paste_staging_dir(default_root)) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > max_age);
        if old && fs::remove_dir_all(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Where an incoming file goes: `default_root` joined with the sanitized relative path, or, for a
/// targeted path, the named absolute folder (or the paste staging folder) joined with it.
pub fn resolve_incoming_path(default_root: &Path, relative_path: &str) -> Result<PathBuf, FsError> {
    match decode_targeted_path(relative_path) {
        Some((PASTE_STAGING_TARGET, rel)) => {
            Ok(paste_staging_dir(default_root).join(sanitize_relative_path(rel)?))
        }
        Some((dir, rel)) => {
            let root = Path::new(dir);
            if dir.is_empty() || !root.is_absolute() {
                return Err(FsError::UnsafePath(dir.to_owned()));
            }
            Ok(root.join(sanitize_relative_path(rel)?))
        }
        None => Ok(default_root.join(sanitize_relative_path(relative_path)?)),
    }
}

/// The display name of an incoming file: the last segment of its relative path.
pub fn incoming_file_name(relative_path: &str) -> String {
    let rel = decode_targeted_path(relative_path).map_or(relative_path, |(_, rel)| rel);
    rel.rsplit(['/', '\\']).next().unwrap_or(rel).to_owned()
}

/// `path` if nothing is there yet, else the first free `name (n).ext` beside it, the way file
/// managers keep both copies.
pub fn unique_destination(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    (1..10_000)
        .map(|n| parent.join(format!("{stem} ({n}){ext}")))
        .find(|p| !p.exists())
        .unwrap_or_else(|| path.to_path_buf())
}

/// Sanitizes an incoming relative transfer path, rejecting `..`, root prefixes, or drive prefixes.
pub fn sanitize_relative_path(rel: &str) -> Result<PathBuf, FsError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(FsError::UnsafePath(rel.to_owned()));
    }
    let normalized = rel.replace('\\', "/");
    if normalized.contains(':') {
        return Err(FsError::UnsafePath(rel.to_owned()));
    }
    let candidate = Path::new(&normalized);
    let mut clean = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
                let reserved = matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                );
                if reserved {
                    return Err(FsError::UnsafePath(rel.to_owned()));
                }
                clean.push(seg);
            }
            _ => return Err(FsError::UnsafePath(rel.to_owned())),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(FsError::UnsafePath(rel.to_owned()));
    }
    Ok(clean)
}

/// Returns `true` when LZ4 frame compression should be applied, skipping already-compressed formats.
pub fn should_compress_extension(file_name: &str) -> bool {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext {
        Some(e) => !PRECOMPRESSED_EXTENSIONS.contains(&e.as_str()),
        None => true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileTransferManifest {
    pub transfer_id: String,
    pub relative_path: String,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub mtime_unix: i64,
    pub file_blake3_hex: String,
    pub compressed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferChunkWire {
    pub chunk_index: u32,
    pub uncompressed_len: u32,
    pub chunk_blake3: [u8; 32],
    pub compressed: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PartSidecar {
    file_blake3_hex: String,
    /// Chunk numbering the completed set refers to; a resume with another chunk size (QUIC stream
    /// vs. UDP lane) must start over. Sidecars written before this field read as 0 and restart.
    #[serde(default)]
    chunk_size: u32,
    // Ordered streams keep a constant-size checkpoint even for multi-GB files.
    #[serde(default)]
    prefix: u32,
    completed_chunks: BTreeSet<u32>,
}

fn total_chunks_for(total_bytes: u64, step: usize) -> u32 {
    if total_bytes == 0 {
        1
    } else {
        total_bytes.div_ceil(step as u64) as u32
    }
}

pub fn build_chunks_for_bytes(
    transfer_id: impl Into<String>,
    relative_path: &str,
    data: &[u8],
    mtime_unix: i64,
    chunk_size: usize,
) -> Result<(FileTransferManifest, Vec<TransferChunkWire>), FsError> {
    let clean = sanitize_relative_path(relative_path)?;
    let clean_str = clean.to_string_lossy().into_owned();
    let compress = should_compress_extension(&clean_str);
    let step = chunk_size.max(1024);
    let file_hash = blake3::hash(data).to_hex().to_string();

    let mut chunks = Vec::new();
    for (idx, slice) in data.chunks(step).enumerate() {
        let digest = *blake3::hash(slice).as_bytes();
        let (payload, used_lz4) = if compress {
            let c = compress_prepend_size(slice);
            if c.len() < slice.len() {
                (c, true)
            } else {
                (slice.to_vec(), false)
            }
        } else {
            (slice.to_vec(), false)
        };
        chunks.push(TransferChunkWire {
            chunk_index: idx as u32,
            uncompressed_len: slice.len() as u32,
            chunk_blake3: digest,
            compressed: used_lz4,
            payload,
        });
    }

    let manifest = FileTransferManifest {
        transfer_id: transfer_id.into(),
        relative_path: clean_str,
        total_bytes: data.len() as u64,
        chunk_size: step as u32,
        total_chunks: chunks.len() as u32,
        mtime_unix,
        file_blake3_hex: file_hash,
        compressed: compress,
    };
    Ok((manifest, chunks))
}

/// Zero-bloat chunked file sender: computes the whole-file BLAKE3 digest once (streamed,
/// multi-threaded) and lazily reads + compresses individual chunks on demand (`O(chunk_size)` RAM)
/// through one shared handle with positional reads.
#[derive(Debug, Clone)]
pub struct StreamingFileSender {
    file: Arc<File>,
    manifest: FileTransferManifest,
    compress: bool,
}

impl StreamingFileSender {
    pub fn open(
        transfer_id: impl Into<String>,
        path: &Path,
        relative_path: &str,
        chunk_size: usize,
    ) -> Result<Self, FsError> {
        let clean = sanitize_relative_path(relative_path)?;
        let clean_str = clean.to_string_lossy().into_owned();
        let compress = should_compress_extension(&clean_str);
        let step = chunk_size.max(1024);

        let _scope = crate::access_scope()?;
        let file = File::open(path)?;
        let meta = file.metadata()?;
        let total_bytes = meta.len();
        let mtime_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);

        let file_blake3_hex = blake3_reader_hex(&mut &file)?;
        let total_chunks = total_chunks_for(total_bytes, step);

        Ok(Self {
            file: Arc::new(file),
            manifest: FileTransferManifest {
                transfer_id: transfer_id.into(),
                relative_path: clean_str,
                total_bytes,
                chunk_size: step as u32,
                total_chunks,
                mtime_unix,
                file_blake3_hex,
                compressed: compress,
            },
            compress,
        })
    }

    pub fn manifest(&self) -> &FileTransferManifest {
        &self.manifest
    }

    /// The same file re-split into `chunk_size` chunks without hashing it again (the digest covers
    /// the whole file), e.g. once the transport turns out to be a QUIC stream.
    pub fn with_chunk_size(&self, chunk_size: usize) -> Self {
        let step = chunk_size.max(1024);
        let mut manifest = self.manifest.clone();
        manifest.chunk_size = step as u32;
        manifest.total_chunks = total_chunks_for(manifest.total_bytes, step);
        Self {
            file: Arc::clone(&self.file),
            manifest,
            compress: self.compress,
        }
    }

    pub fn read_chunk(&self, chunk_index: u32) -> Result<TransferChunkWire, FsError> {
        let total = self.manifest.total_chunks;
        if chunk_index >= total {
            return Err(FsError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("chunk index {chunk_index} out of bounds (total {total})"),
            )));
        }
        let step = u64::from(self.manifest.chunk_size);
        let offset = u64::from(chunk_index).saturating_mul(step);
        let remaining = self.manifest.total_bytes.saturating_sub(offset);
        let mut slice = vec![0u8; step.min(remaining) as usize];
        let read_len = read_full_at(&self.file, &mut slice, offset)?;
        if read_len != slice.len() {
            return Err(FsError::Manifest(
                "source file truncated during transfer".into(),
            ));
        }
        let digest = *blake3::hash(&slice).as_bytes();
        let (payload, used_lz4) = if self.compress && !slice.is_empty() {
            let c = compress_prepend_size(&slice);
            if c.len() < slice.len() {
                (c, true)
            } else {
                (slice, false)
            }
        } else {
            (slice, false)
        };
        Ok(TransferChunkWire {
            chunk_index,
            uncompressed_len: read_len as u32,
            chunk_blake3: digest,
            compressed: used_lz4,
            payload,
        })
    }
}

/// Manages `.omnipart` + `.omnipart.digest` resumable writes and atomic completion.
pub struct ResumableReceiver {
    manifest: FileTransferManifest,
    final_path: PathBuf,
    part_path: PathBuf,
    digest_path: PathBuf,
    part_file: Option<File>,
    sidecar: PartSidecar,
    sidecar_dirty: bool,
    chunks_since_checkpoint: u32,
}

impl ResumableReceiver {
    /// Opens (or resumes) the `.omnipart` for `manifest`. The file lands under `dest_root`, or
    /// under the folder a targeted path names (see [`encode_targeted_path`]).
    pub fn open(dest_root: &Path, manifest: FileTransferManifest) -> Result<Self, FsError> {
        let _scope = crate::access_scope()?;
        let final_path = resolve_incoming_path(dest_root, &manifest.relative_path)?;
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let part_path = PathBuf::from(format!("{}.omnipart", final_path.display()));
        let digest_path = PathBuf::from(format!("{}.omnipart.digest", final_path.display()));

        if manifest.chunk_size == 0
            || (manifest.total_bytes != 0
                && manifest
                    .total_bytes
                    .div_ceil(u64::from(manifest.chunk_size))
                    != u64::from(manifest.total_chunks))
            || (manifest.total_bytes == 0 && manifest.total_chunks > 1)
            || blake3::Hash::from_hex(&manifest.file_blake3_hex).is_err()
        {
            return Err(FsError::Manifest(
                "invalid file size, chunk count or digest".into(),
            ));
        }
        let part_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&part_path)?;
        part_file.try_lock().map_err(std::io::Error::from)?;
        let saved = if part_file.metadata()?.len() == manifest.total_bytes && digest_path.exists() {
            serde_json::from_slice::<PartSidecar>(&fs::read(&digest_path)?)
                .ok()
                .filter(|saved| {
                    saved.file_blake3_hex == manifest.file_blake3_hex
                        && saved.chunk_size == manifest.chunk_size
                        && saved.prefix <= manifest.total_chunks
                        && saved
                            .completed_chunks
                            .iter()
                            .all(|&i| i < manifest.total_chunks)
                })
        } else {
            None
        };
        let sidecar = if let Some(mut saved) = saved {
            // Fold older checkpoints that listed every completed index.
            while saved.completed_chunks.remove(&saved.prefix) {
                saved.prefix += 1;
            }
            saved
        } else {
            if digest_path.exists() {
                fs::remove_file(&digest_path)?;
            }
            part_file.set_len(0)?;
            part_file.set_len(manifest.total_bytes)?;
            PartSidecar {
                file_blake3_hex: manifest.file_blake3_hex.clone(),
                chunk_size: manifest.chunk_size,
                ..Default::default()
            }
        };

        Ok(Self {
            manifest,
            final_path,
            part_path,
            digest_path,
            part_file: Some(part_file),
            sidecar,
            sidecar_dirty: false,
            chunks_since_checkpoint: 0,
        })
    }

    /// First missing chunk on a reliable, ordered stream.
    pub fn resume_index(&self) -> u32 {
        self.sidecar.prefix
    }

    pub fn resumed_bytes(&self) -> u64 {
        (u64::from(self.resume_index()) * u64::from(self.manifest.chunk_size))
            .min(self.manifest.total_bytes)
    }

    pub fn missing_chunks(&self) -> Vec<u32> {
        (self.sidecar.prefix..self.manifest.total_chunks)
            .filter(|idx| !self.sidecar.completed_chunks.contains(idx))
            .collect()
    }

    fn persist_sidecar(&mut self) -> Result<(), FsError> {
        if !self.sidecar_dirty {
            return Ok(());
        }
        let sidecar_bytes =
            serde_json::to_vec(&self.sidecar).map_err(|e| FsError::Manifest(e.to_string()))?;
        let _scope = crate::access_scope()?;
        let mut tmp =
            tempfile::NamedTempFile::new_in(self.digest_path.parent().unwrap_or(Path::new(".")))?;
        tmp.write_all(&sidecar_bytes)?;
        tmp.persist(&self.digest_path).map_err(|e| e.error)?;
        self.sidecar_dirty = false;
        self.chunks_since_checkpoint = 0;
        Ok(())
    }

    pub fn write_chunk(&mut self, chunk: &TransferChunkWire) -> Result<(), FsError> {
        let offset = u64::from(chunk.chunk_index) * u64::from(self.manifest.chunk_size);
        let expected = self
            .manifest
            .total_bytes
            .saturating_sub(offset)
            .min(u64::from(self.manifest.chunk_size)) as u32;
        if chunk.chunk_index >= self.manifest.total_chunks
            || chunk.uncompressed_len != expected
            || (chunk.compressed && chunk.payload.get(..4) != Some(&expected.to_le_bytes()[..]))
        {
            return Err(FsError::ChunkHashMismatch(chunk.chunk_index));
        }
        if chunk.chunk_index < self.sidecar.prefix
            || self.sidecar.completed_chunks.contains(&chunk.chunk_index)
        {
            return Ok(());
        }
        let decompressed;
        let raw: &[u8] = if chunk.compressed {
            decompressed = decompress_size_prepended(&chunk.payload)
                .map_err(|e| FsError::Decompress(e.to_string()))?;
            &decompressed
        } else {
            &chunk.payload
        };
        if raw.len() != expected as usize || blake3::hash(raw).as_bytes() != &chunk.chunk_blake3 {
            return Err(FsError::ChunkHashMismatch(chunk.chunk_index));
        }

        let f = self
            .part_file
            .as_mut()
            .ok_or_else(|| FsError::Manifest("part file already closed".into()))?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(raw)?;

        if chunk.chunk_index == self.sidecar.prefix {
            self.sidecar.prefix += 1;
            while self.sidecar.completed_chunks.remove(&self.sidecar.prefix) {
                self.sidecar.prefix += 1;
            }
        } else {
            self.sidecar.completed_chunks.insert(chunk.chunk_index);
        }
        self.sidecar_dirty = true;
        self.chunks_since_checkpoint += 1;
        // Batch sidecar disk checkpoints every 32 chunks (~768 KiB) to avoid per-chunk NTFS open/close overhead
        if self.chunks_since_checkpoint >= 32 {
            self.persist_sidecar()?;
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Result<PathBuf, FsError> {
        if self.resume_index() != self.manifest.total_chunks {
            return Err(FsError::Manifest("missing file chunks".into()));
        }
        let f = self
            .part_file
            .as_mut()
            .expect("receiver owns its part file");
        f.sync_all()?;
        f.seek(SeekFrom::Start(0))?;
        let _scope = crate::access_scope()?;
        // Streamed: the old `fs::read` held the whole file in RAM (multi-GB downloads ran out).
        let actual_hex = blake3_reader_hex(f)?;
        if actual_hex != self.manifest.file_blake3_hex {
            // Never let a corrupted completed checkpoint poison all subsequent retries.
            self.sidecar.prefix = 0;
            self.sidecar.completed_chunks.clear();
            self.sidecar_dirty = true;
            self.persist_sidecar()?;
            return Err(FsError::FileDigestMismatch);
        }
        // Never replace a file that is already there: keep both, like a file manager.
        self.final_path = unique_destination(&self.final_path);
        fs::rename(&self.part_path, &self.final_path)?;
        self.sidecar_dirty = false;
        let _ = fs::remove_file(&self.digest_path);
        if let Ok(secs) = u64::try_from(self.manifest.mtime_unix)
            && let Ok(f) = OpenOptions::new().write(true).open(&self.final_path)
        {
            let mtime = UNIX_EPOCH + Duration::from_secs(secs);
            let _ = f.set_times(FileTimes::new().set_modified(mtime));
        }
        Ok(std::mem::take(&mut self.final_path))
    }
}

impl Drop for ResumableReceiver {
    fn drop(&mut self) {
        if let Some(f) = self.part_file.as_mut() {
            let _ = f.flush();
        }
        if self.sidecar_dirty {
            let _ = self.persist_sidecar();
        }
    }
}

/// Lazy virtual clipboard (`CLIPRDR`) metadata manifest: announces copied files immediately
/// while deferring actual byte transfer until the destination pastes/requests a `file_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardFileDescriptor {
    pub file_id: u32,
    pub relative_path: String,
    pub size_bytes: u64,
    pub mtime_unix: i64,
}

#[derive(Debug, Default)]
pub struct LazyClipboardRegistry {
    offered: HashMap<u32, (ClipboardFileDescriptor, PathBuf)>,
}

impl LazyClipboardRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn announce_files(
        &mut self,
        entries: Vec<(String, PathBuf, u64, i64)>,
    ) -> Result<Vec<ClipboardFileDescriptor>, FsError> {
        self.offered.clear();
        let mut descriptors = Vec::with_capacity(entries.len());
        for (idx, (rel, local_path, size_bytes, mtime_unix)) in entries.into_iter().enumerate() {
            let clean = sanitize_relative_path(&rel)?;
            let file_id = (idx + 1) as u32;
            let desc = ClipboardFileDescriptor {
                file_id,
                relative_path: clean.to_string_lossy().into_owned(),
                size_bytes,
                mtime_unix,
            };
            self.offered.insert(file_id, (desc.clone(), local_path));
            descriptors.push(desc);
        }
        Ok(descriptors)
    }

    pub fn resolve_lazy_pull(&self, file_id: u32) -> Option<&Path> {
        self.offered.get(&file_id).map(|(_, p)| p.as_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targeted_paths_resolve_under_the_named_folder() {
        let root = std::env::temp_dir().join(format!("odfs-target-{}", std::process::id()));
        let target = root.join("Desktop");
        let enc = encode_targeted_path(&target.to_string_lossy(), "sub/report.txt");
        assert_eq!(
            decode_targeted_path(&enc),
            Some((target.to_str().unwrap(), "sub/report.txt"))
        );
        assert_eq!(
            resolve_incoming_path(Path::new("unused"), &enc).unwrap(),
            target.join("sub").join("report.txt")
        );
        assert_eq!(incoming_file_name(&enc), "report.txt");
        assert_eq!(
            resolve_incoming_path(
                &root,
                &encode_targeted_path(PASTE_STAGING_TARGET, "b1/x.png")
            )
            .unwrap(),
            paste_staging_dir(&root).join("b1").join("x.png")
        );
        // Plain relative paths still go to the default root.
        assert_eq!(
            resolve_incoming_path(Path::new("recv"), "a/b.txt").unwrap(),
            Path::new("recv").join("a").join("b.txt")
        );
        // The relative part is still sanitized, and the folder must be absolute.
        assert!(resolve_incoming_path(&root, &encode_targeted_path("C:\\x", "../e")).is_err());
        assert!(resolve_incoming_path(&root, &encode_targeted_path("rel/dir", "a")).is_err());

        // Finished files never replace one that is already there.
        fs::create_dir_all(&target).unwrap();
        let existing = target.join("a.txt");
        fs::write(&existing, b"old").unwrap();
        assert_eq!(unique_destination(&existing), target.join("a (1).txt"));
        let data = b"new contents".to_vec();
        let (mut manifest, chunks) = build_chunks_for_bytes("t1", "a.txt", &data, 0, 1024).unwrap();
        manifest.relative_path = encode_targeted_path(&target.to_string_lossy(), "a.txt");
        let mut rx = ResumableReceiver::open(Path::new("unused"), manifest).unwrap();
        for c in &chunks {
            rx.write_chunk(c).unwrap();
        }
        let done = rx.finalize().unwrap();
        assert_eq!(done, target.join("a (1).txt"));
        assert_eq!(fs::read(&done).unwrap(), data);
        assert_eq!(fs::read(&existing).unwrap(), b"old");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn path_sanitizer_blocks_traversal_and_drive_injection() {
        assert!(sanitize_relative_path("../etc/passwd").is_err());
        // A targeted path is not a plain relative path.
        assert!(sanitize_relative_path(&encode_targeted_path("C:\\x", "a.txt")).is_err());
        assert!(sanitize_relative_path("/abs/path").is_err());
        assert!(sanitize_relative_path("C:\\Windows\\System32").is_err());
        assert_eq!(
            sanitize_relative_path("docs/report.txt").unwrap(),
            PathBuf::from("docs/report.txt")
        );
    }

    #[test]
    fn resumable_transfer_recovers_missing_chunks_and_verifies_blake3() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut payload = Vec::new();
        for i in 0..8000u32 {
            payload.extend_from_slice(&format!("omnidesk-line-{i:05}\n").into_bytes());
        }

        let (manifest, chunks) =
            build_chunks_for_bytes("tx-01", "logs/session.log", &payload, 1_700_000_123, 16_384)
                .expect("chunk");
        assert!(chunks.len() >= 8);
        assert!(chunks[0].compressed);

        // Write only the first half of chunks, then drop receiver to simulate interrupted link!
        {
            let mut rx = ResumableReceiver::open(dir.path(), manifest.clone()).expect("open 1");
            for ch in chunks.iter().take(4) {
                rx.write_chunk(ch).expect("write first half");
            }
        }

        // Re-open and verify first 4 chunks are remembered via `.omnipart.digest`!
        let mut rx2 = ResumableReceiver::open(dir.path(), manifest).expect("open 2");
        let missing = rx2.missing_chunks();
        assert!(!missing.contains(&0));
        assert!(missing.contains(&4));

        for idx in missing {
            rx2.write_chunk(&chunks[idx as usize])
                .expect("write remaining");
        }
        let final_file = rx2.finalize().expect("finalize");
        assert_eq!(fs::read(final_file).unwrap(), payload);
    }

    #[test]
    fn corrupt_checkpoint_data_never_publishes_a_file_or_poisons_the_next_retry() {
        let dir = tempfile::tempdir().unwrap();
        let data = vec![42; 2049];
        let (m, chunks) = build_chunks_for_bytes("a", "data.bin", &data, 0, 1024).unwrap();
        {
            let mut rx = ResumableReceiver::open(dir.path(), m.clone()).unwrap();
            assert!(ResumableReceiver::open(dir.path(), m.clone()).is_err());
            rx.write_chunk(&chunks[0]).unwrap();
            rx.write_chunk(&chunks[2]).unwrap();
            assert_eq!(rx.resume_index(), 1);
            assert!(rx.finalize().is_err());
        }
        let path = dir.path().join("data.bin");
        assert!(!path.exists());
        let part = dir.path().join("data.bin.omnipart");
        OpenOptions::new()
            .write(true)
            .open(&part)
            .unwrap()
            .write_all(&[99])
            .unwrap();
        let mut rx = ResumableReceiver::open(dir.path(), m.clone()).unwrap();
        assert_eq!(rx.missing_chunks(), vec![1]);
        rx.write_chunk(&chunks[1]).unwrap();
        assert_eq!(rx.resumed_bytes(), 2049);
        assert!(matches!(rx.finalize(), Err(FsError::FileDigestMismatch)));
        assert!(!path.exists());
        let mut rx = ResumableReceiver::open(dir.path(), m).unwrap();
        assert_eq!(rx.resume_index(), 0);
        for chunk in &chunks {
            rx.write_chunk(chunk).unwrap();
        }
        assert_eq!(fs::read(rx.finalize().unwrap()).unwrap(), data);
    }

    #[test]
    fn invalid_chunks_and_truncated_parts_cannot_advance_the_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (m, chunks) = build_chunks_for_bytes("a", "data.bin", &[42; 2049], 0, 1024).unwrap();
        let mut rx = ResumableReceiver::open(dir.path(), m.clone()).unwrap();
        let mut wire = chunks[0].clone();
        wire.chunk_blake3[0] ^= 1;
        assert!(rx.write_chunk(&wire).is_err());
        wire = chunks[0].clone();
        wire.uncompressed_len += 1;
        assert!(rx.write_chunk(&wire).is_err());
        wire = chunks[0].clone();
        wire.chunk_index = m.total_chunks;
        assert!(rx.write_chunk(&wire).is_err());
        assert_eq!(rx.resume_index(), 0);
        rx.write_chunk(&chunks[0]).unwrap();
        drop(rx);
        fs::write(dir.path().join("data.bin.omnipart"), [0]).unwrap();
        let rx = ResumableReceiver::open(dir.path(), m).unwrap();
        assert_eq!(rx.resume_index(), 0);
    }

    #[test]
    fn precompressed_extensions_skip_lz4() {
        assert!(!should_compress_extension("archive.7z"));
        assert!(!should_compress_extension("movie.mp4"));
        assert!(should_compress_extension("source.rs"));
    }

    #[test]
    fn streaming_file_sender_roundtrips_into_resumable_receiver() {
        let src_dir = tempfile::tempdir().expect("src dir");
        let dst_dir = tempfile::tempdir().expect("dst dir");
        let src_path = src_dir.path().join("payload.log");
        let mut data = Vec::new();
        for i in 0..4000u32 {
            data.extend_from_slice(&format!("stream-chunk-row-{i:05}\n").into_bytes());
        }
        fs::write(&src_path, &data).unwrap();

        let sender =
            StreamingFileSender::open("tx-stream-1", &src_path, "logs/stream.log", 8192).unwrap();
        let manifest = sender.manifest().clone();
        assert_eq!(manifest.total_bytes, data.len() as u64);
        assert!(manifest.total_chunks >= 8);

        let mut rx = ResumableReceiver::open(dst_dir.path(), manifest.clone()).unwrap();
        for idx in 0..manifest.total_chunks {
            let ch = sender.read_chunk(idx).unwrap();
            rx.write_chunk(&ch).unwrap();
        }
        let out_path = rx.finalize().unwrap();
        assert_eq!(fs::read(out_path).unwrap(), data);
    }

    /// A partial download resumed with a different chunk size must not trust the old completed
    /// chunk numbers (it would skip data and fail the whole-file digest).
    #[test]
    fn resume_with_different_chunk_size_restarts_cleanly() {
        let src_dir = tempfile::tempdir().expect("src dir");
        let dst_dir = tempfile::tempdir().expect("dst dir");
        let src_path = src_dir.path().join("mixed.bin");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&src_path, &data).unwrap();

        let big = StreamingFileSender::open("tx-mix", &src_path, "mixed.bin", 64 * 1024).unwrap();
        {
            let mut rx = ResumableReceiver::open(dst_dir.path(), big.manifest().clone()).unwrap();
            rx.write_chunk(&big.read_chunk(0).unwrap()).unwrap();
            rx.write_chunk(&big.read_chunk(1).unwrap()).unwrap();
        }
        let small = big.with_chunk_size(16 * 1024);
        let mut rx = ResumableReceiver::open(dst_dir.path(), small.manifest().clone()).unwrap();
        assert_eq!(
            rx.missing_chunks().len() as u32,
            small.manifest().total_chunks
        );
        for idx in 0..small.manifest().total_chunks {
            rx.write_chunk(&small.read_chunk(idx).unwrap()).unwrap();
        }
        assert_eq!(fs::read(rx.finalize().unwrap()).unwrap(), data);
    }

    /// Multi-block (> 4 MiB) multi-threaded hashing must equal a one-shot digest, and a sender
    /// re-chunked for QUIC streams must still round-trip and pass whole-file verification.
    #[test]
    fn rechunked_multi_block_sender_roundtrips_with_streamed_digest() {
        let src_dir = tempfile::tempdir().expect("src dir");
        let dst_dir = tempfile::tempdir().expect("dst dir");
        let src_path = src_dir.path().join("big.bin");
        let data: Vec<u8> = (0..(9 * 1024 * 1024 + 4321u32))
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        fs::write(&src_path, &data).unwrap();

        let small = StreamingFileSender::open("tx-big", &src_path, "big.bin", 24 * 1024).unwrap();
        assert_eq!(
            small.manifest().file_blake3_hex,
            blake3::hash(&data).to_hex().to_string()
        );
        let sender = small.with_chunk_size(QUIC_STREAM_CHUNK_SIZE);
        let manifest = sender.manifest().clone();
        assert_eq!(manifest.chunk_size as usize, QUIC_STREAM_CHUNK_SIZE);
        assert_eq!(manifest.total_chunks, 37);
        assert_eq!(manifest.file_blake3_hex, small.manifest().file_blake3_hex);

        let mut rx = ResumableReceiver::open(dst_dir.path(), manifest.clone()).unwrap();
        for idx in (0..manifest.total_chunks).rev() {
            rx.write_chunk(&sender.read_chunk(idx).unwrap()).unwrap();
        }
        let out_path = rx.finalize().unwrap();
        assert_eq!(fs::read(out_path).unwrap(), data);
    }
}
