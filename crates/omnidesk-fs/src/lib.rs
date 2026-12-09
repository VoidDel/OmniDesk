//! Resumable chunked file transfer, ScavengerPacer congestion-yielding limiter, and CLIPRDR clipboard.

pub mod pacer;
pub mod transfer;

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

pub use pacer::{
    MIN_BULK_FLOOR_KBPS, PacerMode, PacerSnapshot, PacerTelemetryInput, SCAVENGER_TARGET_QUEUE_MS,
    ScavengerPacer,
};
pub use transfer::{
    ClipboardFileDescriptor, DEFAULT_CHUNK_SIZE, FileTransferManifest, FsError,
    LazyClipboardRegistry, ResumableReceiver, StreamingFileSender, TransferChunkWire,
    build_chunks_for_bytes, sanitize_relative_path, should_compress_extension,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

pub fn list_local_directory(dir: &Path) -> Result<Vec<DirectoryEntryInfo>, FsError> {
    let mut items = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let meta = entry.metadata()?;
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(0))
            .unwrap_or(0);
        items.push(DirectoryEntryInfo {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: entry.path().to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            size_bytes: if meta.is_dir() { 0 } else { meta.len() },
            modified_ms,
        });
    }
    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    Ok(items)
}

pub fn default_target_queue_ms() -> f64 {
    SCAVENGER_TARGET_QUEUE_MS
}

/// Writes UTF-8 text to the host OS clipboard (Windows/macOS/Linux) via `arboard`.
pub fn set_system_clipboard_text(text: &str) -> Result<(), String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.set_text(text.to_owned()).map_err(|e| e.to_string())
}

/// Reads UTF-8 text from the host OS clipboard (Windows/macOS/Linux) via `arboard`.
pub fn get_system_clipboard_text() -> Result<String, String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.get_text().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_queue_is_sub_frame() {
        let budget = default_target_queue_ms();
        assert!(budget > 0.0 && budget < 16.6);
    }
}
