//! Resumable chunked transfer (`.omnipart` + `blake3`), adaptive LZ4 compression, path guard, and CLIPRDR lazy sync.

use lz4_flex::{compress_prepend_size, decompress_size_prepended};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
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
            Component::Normal(seg) => clean.push(seg),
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

/// Streams a file from disk in `chunk_size` blocks, computing per-chunk and full-file BLAKE3 digests
/// without loading a second uncompressed copy of the entire file.
pub fn build_chunks_for_file(
    transfer_id: impl Into<String>,
    relative_path: &str,
    file_path: &Path,
    chunk_size: usize,
) -> Result<(FileTransferManifest, Vec<TransferChunkWire>), FsError> {
    let clean = sanitize_relative_path(relative_path)?;
    let clean_str = clean.to_string_lossy().into_owned();
    let compress = should_compress_extension(&clean_str);
    let step = chunk_size.max(4096);

    let meta = fs::metadata(file_path)?;
    let mtime_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut f = File::open(file_path)?;
    let mut full_hasher = blake3::Hasher::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; step];
    let mut idx = 0u32;

    loop {
        let mut filled = 0;
        while filled < step {
            let n = f.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let slice = &buf[..filled];
        full_hasher.update(slice);
        let chunk_digest = *blake3::hash(slice).as_bytes();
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
            chunk_index: idx,
            uncompressed_len: filled as u32,
            chunk_blake3: chunk_digest,
            compressed: used_lz4,
            payload,
        });
        idx += 1;
        if filled < step {
            break;
        }
    }

    let manifest = FileTransferManifest {
        transfer_id: transfer_id.into(),
        relative_path: clean_str,
        total_bytes: meta.len(),
        chunk_size: step as u32,
        total_chunks: chunks.len() as u32,
        mtime_unix,
        file_blake3_hex: full_hasher.finalize().to_hex().to_string(),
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
    sidecar: PartSidecar,
}

impl ResumableReceiver {
    pub fn open(dest_root: &Path, manifest: FileTransferManifest) -> Result<Self, FsError> {
        let rel = sanitize_relative_path(&manifest.relative_path)?;
        let final_path = dest_root.join(&rel);
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let part_path = final_path.with_extension("omnipart");
        let digest_path = final_path.with_extension("omnipart.digest");

        let sidecar = if digest_path.exists() && part_path.exists() {
            let raw = fs::read(&digest_path)?;
            let parsed: PartSidecar =
                serde_json::from_slice(&raw).unwrap_or_else(|_| PartSidecar::default());
            if parsed.file_blake3_hex == manifest.file_blake3_hex {
                parsed
            } else {
                PartSidecar {
                    file_blake3_hex: manifest.file_blake3_hex.clone(),
                    completed_chunks: BTreeSet::new(),
                }
            }
        } else {
            let f = File::create(&part_path)?;
            f.set_len(manifest.total_bytes)?;
            PartSidecar {
                file_blake3_hex: manifest.file_blake3_hex.clone(),
                completed_chunks: BTreeSet::new(),
            }
        };

        Ok(Self {
            manifest,
            final_path,
            part_path,
            digest_path,
            sidecar,
        })
    }

    pub fn missing_chunks(&self) -> Vec<u32> {
        (0..self.manifest.total_chunks)
            .filter(|idx| !self.sidecar.completed_chunks.contains(idx))
            .collect()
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
        let mut f = OpenOptions::new().write(true).open(&self.part_path)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&raw)?;
        f.flush()?;

        self.sidecar.completed_chunks.insert(chunk.chunk_index);
        let sidecar_bytes =
            serde_json::to_vec(&self.sidecar).map_err(|e| FsError::Manifest(e.to_string()))?;
        fs::write(&self.digest_path, sidecar_bytes)?;
        Ok(())
    }

    pub fn finalize(self) -> Result<PathBuf, FsError> {
        let mut f = File::open(&self.part_path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 65_536];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        drop(f);
        let actual_hex = hasher.finalize().to_hex().to_string();
        if actual_hex != self.manifest.file_blake3_hex {
            return Err(FsError::FileDigestMismatch);
        }
        if self.final_path.exists() {
            let _ = fs::remove_file(&self.final_path);
        }
        fs::rename(&self.part_path, &self.final_path)?;
        let _ = fs::remove_file(&self.digest_path);
        if let Ok(secs) = u64::try_from(self.manifest.mtime_unix)
            && let Ok(f_out) = OpenOptions::new().write(true).open(&self.final_path)
        {
            let mtime = UNIX_EPOCH + Duration::from_secs(secs);
            let _ = f_out.set_times(FileTimes::new().set_modified(mtime));
        }
        Ok(self.final_path)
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
