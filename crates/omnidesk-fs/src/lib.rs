//! Resumable chunked file transfer, ScavengerPacer congestion-yielding limiter, and CLIPRDR clipboard.

pub mod pacer;
pub mod transfer;

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub use pacer::{
    BulkLinkSample, BulkRateGovernor, MIN_BULK_FLOOR_KBPS, PacerMode, PacerSnapshot,
    PacerTelemetryInput, SCAVENGER_TARGET_QUEUE_MS, ScavengerPacer,
};
pub use transfer::{
    ClipboardFileDescriptor, DEFAULT_CHUNK_SIZE, FILE_PREPARING_HEARTBEAT, FILE_PREPARING_MARKER,
    FileTransferManifest, FsError, LazyClipboardRegistry, PASTE_STAGING_TARGET,
    QUIC_STREAM_CHUNK_SIZE, ResumableReceiver, StreamingFileSender, TransferChunkWire,
    blake3_file_hex, build_chunks_for_bytes, decode_targeted_path, encode_targeted_path,
    incoming_file_name, paste_staging_dir, prune_paste_staging, resolve_incoming_path,
    sanitize_relative_path, should_compress_extension, unique_destination,
};

/// Keeps a thread in the identity it switched to; dropping it switches back.
pub type AccessGuard = Box<dyn std::any::Any>;

static ACCESS_SCOPE: std::sync::OnceLock<fn() -> Result<AccessGuard, String>> =
    std::sync::OnceLock::new();

/// Makes every file operation a remote peer can trigger run inside `enter`. The Windows agent
/// runs as SYSTEM and uses this to touch files only as the logged-in user.
pub fn set_access_scope(enter: fn() -> Result<AccessGuard, String>) {
    let _ = ACCESS_SCOPE.set(enter);
}

pub(crate) fn access_scope() -> Result<Option<AccessGuard>, FsError> {
    ACCESS_SCOPE
        .get()
        .map(|enter| enter().map_err(FsError::NoAccess))
        .transpose()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

/// Pseudo-path that lists drive roots (`C:\\`, `D:\\`, ...) instead of a directory, so a browser
/// can move between drives; on Unix it lists `/`.
pub const DRIVES_PATH: &str = "::drives";

/// The mounted drive roots of this machine as directory entries.
pub fn list_drive_roots() -> Vec<DirectoryEntryInfo> {
    let root = |path: String| DirectoryEntryInfo {
        name: path.trim_end_matches(['\\', '/']).to_owned(),
        path,
        is_dir: true,
        size_bytes: 0,
        modified_ms: 0,
    };
    #[cfg(windows)]
    {
        // The drive bitmask needs no disk I/O. Probing each root instead (`fs::metadata`) blocks
        // for seconds on empty optical drives and disconnected network shares, long enough for a
        // remote listing request to time out.
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetLogicalDrives() -> u32;
        }
        // SAFETY: no arguments; returns a bitmask (bit 0 = A:) or 0 on failure.
        let mask = unsafe { GetLogicalDrives() };
        (0u8..26)
            .filter(|bit| mask & (1u32 << bit) != 0)
            .map(|bit| format!("{}:\\", (b'A' + bit) as char))
            .map(root)
            .collect()
    }
    #[cfg(not(windows))]
    {
        let mut roots = vec![DirectoryEntryInfo {
            name: "/".to_owned(),
            ..root("/".to_owned())
        }];
        roots.retain(|r| Path::new(&r.path).exists());
        roots
    }
}

/// Lists `path` (or the drive roots for [`DRIVES_PATH`]) and returns it with its absolute path, so a
/// relative request such as `.` still lets the browser walk up to the parent directory.
/// Where a remote browser starts when it names no path. A host running as a service has
/// `C:\Windows\System32` as its working directory, so `.` is no use: Windows starts at the drive
/// list, other systems at the home directory.
pub fn default_remote_browse_path() -> String {
    if cfg!(windows) {
        return DRIVES_PATH.to_owned();
    }
    std::env::var("HOME")
        .ok()
        .filter(|home| Path::new(home).is_dir())
        .unwrap_or_else(|| "/".to_owned())
}

pub fn list_directory_or_drives(path: &str) -> Result<(String, Vec<DirectoryEntryInfo>), FsError> {
    let _scope = access_scope()?;
    if path == DRIVES_PATH {
        return Ok((DRIVES_PATH.to_owned(), list_drive_roots()));
    }
    let target = std::path::absolute(Path::new(path)).unwrap_or_else(|_| Path::new(path).into());
    let entries = list_local_directory(&target)?;
    Ok((target.display().to_string(), entries))
}

/// Lists one directory, directories first. Entries whose metadata cannot be read (locked system
/// files, dangling links) are skipped rather than failing the whole listing.
pub fn list_local_directory(dir: &Path) -> Result<Vec<DirectoryEntryInfo>, FsError> {
    let mut items = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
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

/// Puts a list of files on the OS clipboard, as a file manager's Copy does, so Paste copies them.
pub fn set_system_clipboard_files(paths: &[PathBuf]) -> Result<(), String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.set().file_list(paths).map_err(|e| e.to_string())
}

/// Files on the OS clipboard (copied in a file manager); empty when it holds something else.
pub fn get_system_clipboard_files() -> Vec<PathBuf> {
    arboard::Clipboard::new()
        .and_then(|mut cb| cb.get().file_list())
        .unwrap_or_default()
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
    fn drive_roots_and_absolute_listing() {
        let roots = list_drive_roots();
        assert!(!roots.is_empty());
        assert!(roots.iter().all(|r| r.is_dir));
        // Empty optical drives are listed (without media) but at least the system drive is readable.
        assert!(roots.iter().any(|r| Path::new(&r.path).exists()));
        let (current, _) = list_directory_or_drives(".").unwrap();
        assert!(Path::new(&current).is_absolute());
        let (drives, entries) = list_directory_or_drives(DRIVES_PATH).unwrap();
        assert_eq!(drives, DRIVES_PATH);
        assert_eq!(entries.len(), roots.len());
    }

    #[test]
    fn target_queue_is_sub_frame() {
        let budget = default_target_queue_ms();
        assert!(budget > 0.0 && budget < 16.6);
    }
}
