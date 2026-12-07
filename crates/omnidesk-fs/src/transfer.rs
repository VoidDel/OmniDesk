//! Resumable chunked transfer (`.omnipart` + `blake3`), adaptive LZ4 compression, path guard, and CLIPRDR lazy sync.

use lz4_flex::{compress_prepend_size, decompress_size_prepended};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_CHUNK_SIZE: usize = 256 * 1024;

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
}

const PRECOMPRESSED_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "gz", "tgz", "bz2", "xz", "zst", "lz4", "mp4", "mkv", "webm", "mov", "avi",
    "mp3", "aac", "flac", "ogg", "jpg", "jpeg", "png", "webp", "avif", "gif", "pdf", "iso", "dmg",
    "whl", "deb", "rpm",
];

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
    completed_chunks: BTreeSet<u32>,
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
    pub fn open(dest_root: &Path, manifest: FileTransferManifest) -> Result<Self, FsError> {
        let rel = sanitize_relative_path(&manifest.relative_path)?;
        let final_path = dest_root.join(&rel);
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let part_path = PathBuf::from(format!("{}.omnipart", final_path.display()));
        let digest_path = PathBuf::from(format!("{}.omnipart.digest", final_path.display()));

        let (sidecar, part_file) = if digest_path.exists() && part_path.exists() {
            let raw = fs::read(&digest_path)?;
            let parsed: PartSidecar =
                serde_json::from_slice(&raw).unwrap_or_else(|_| PartSidecar::default());
            if parsed.file_blake3_hex == manifest.file_blake3_hex {
                let f = OpenOptions::new().read(true).write(true).open(&part_path)?;
                (parsed, f)
            } else {
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&part_path)?;
                f.set_len(manifest.total_bytes)?;
                (
                    PartSidecar {
                        file_blake3_hex: manifest.file_blake3_hex.clone(),
                        completed_chunks: BTreeSet::new(),
                    },
                    f,
                )
            }
        } else {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&part_path)?;
            f.set_len(manifest.total_bytes)?;
            (
                PartSidecar {
                    file_blake3_hex: manifest.file_blake3_hex.clone(),
                    completed_chunks: BTreeSet::new(),
                },
                f,
            )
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

    pub fn missing_chunks(&self) -> Vec<u32> {
        (0..self.manifest.total_chunks)
            .filter(|idx| !self.sidecar.completed_chunks.contains(idx))
            .collect()
    }

    fn persist_sidecar(&mut self) -> Result<(), FsError> {
        if !self.sidecar_dirty {
            return Ok(());
        }
        let sidecar_bytes =
            serde_json::to_vec(&self.sidecar).map_err(|e| FsError::Manifest(e.to_string()))?;
        fs::write(&self.digest_path, sidecar_bytes)?;
        self.sidecar_dirty = false;
        self.chunks_since_checkpoint = 0;
        Ok(())
    }

    pub fn write_chunk(&mut self, chunk: &TransferChunkWire) -> Result<(), FsError> {
        if self.sidecar.completed_chunks.contains(&chunk.chunk_index) {
            return Ok(());
        }
        let raw = if chunk.compressed {
            decompress_size_prepended(&chunk.payload)
                .map_err(|e| FsError::Decompress(e.to_string()))?
        } else {
            chunk.payload.clone()
        };
        if blake3::hash(&raw).as_bytes() != &chunk.chunk_blake3 {
            return Err(FsError::ChunkHashMismatch(chunk.chunk_index));
        }

        let offset = u64::from(chunk.chunk_index) * u64::from(self.manifest.chunk_size);
        let f = self
            .part_file
            .as_mut()
            .ok_or_else(|| FsError::Manifest("part file already closed".into()))?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&raw)?;

        self.sidecar.completed_chunks.insert(chunk.chunk_index);
        self.sidecar_dirty = true;
        self.chunks_since_checkpoint += 1;
        // Batch sidecar disk checkpoints every 32 chunks (~768 KiB) to avoid per-chunk NTFS open/close overhead
        if self.chunks_since_checkpoint >= 32 {
            self.persist_sidecar()?;
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Result<PathBuf, FsError> {
        if let Some(mut f) = self.part_file.take() {
            f.flush()?;
        }
        self.sidecar_dirty = false;
        let bytes = fs::read(&self.part_path)?;
        let actual_hex = blake3::hash(&bytes).to_hex().to_string();
        if actual_hex != self.manifest.file_blake3_hex {
            return Err(FsError::FileDigestMismatch);
        }
        fs::rename(&self.part_path, &self.final_path)?;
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
        if let Some(mut f) = self.part_file.take() {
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
    fn path_sanitizer_blocks_traversal_and_drive_injection() {
        assert!(sanitize_relative_path("../etc/passwd").is_err());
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
    fn precompressed_extensions_skip_lz4() {
        assert!(!should_compress_extension("archive.7z"));
        assert!(!should_compress_extension("movie.mp4"));
        assert!(should_compress_extension("source.rs"));
    }
}
