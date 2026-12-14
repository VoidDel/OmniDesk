//! File listing, upload and download over P2P sessions and SFTP.

use super::session::ActiveRemoteSession;
use super::{Controller, TransferMonitorEntry, now_epoch_ms};
use crate::AuditKind;
use crate::bulk_link::{BulkLink, BulkPacer, SendPace, TransferSpeed};
use omnidesk_fs::{
    DirectoryEntryInfo, FILE_PREPARING_MARKER, FileTransferManifest, QUIC_STREAM_CHUNK_SIZE,
    ResumableReceiver, StreamingFileSender, TransferChunkWire, list_directory_or_drives,
};
use omnidesk_net::{QuicPeerSession, read_quic_stream_msg, write_quic_stream_msg};
use omnidesk_proto::SessionMessage;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDirListingPayload {
    pub current_path: String,
    pub entries: Vec<DirectoryEntryInfo>,
}

pub fn browse_local_directory(path: Option<String>) -> Result<RemoteDirListingPayload, String> {
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => p,
        None => default_browse_dir().display().to_string(),
    };
    let (current_path, entries) = list_directory_or_drives(&target).map_err(|e| e.to_string())?;
    Ok(RemoteDirListingPayload {
        current_path,
        entries,
    })
}

/// Where a file browser opens: the user's home folder, not the app's install directory.
fn default_browse_dir() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf())
}

pub async fn list_remote_directory(
    state: &Arc<Controller>,
    session_id: String,
    path: Option<String>,
) -> Result<RemoteDirListingPayload, String> {
    if session_id.starts_with("ssh-") {
        let (canonical, sftp_entries) = state
            .ssh_manager
            .sftp_list_dir(&session_id, path.as_deref())
            .await
            .map_err(|e| e.to_string())?;
        return Ok(RemoteDirListingPayload {
            current_path: canonical,
            entries: sftp_entries
                .into_iter()
                .map(|e| DirectoryEntryInfo {
                    name: e.name,
                    path: e.path,
                    is_dir: e.is_dir,
                    size_bytes: e.size_bytes,
                    modified_ms: e.modified_ms,
                })
                .collect(),
        });
    }

    let handle = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "session not found".to_owned())?;
    let mut guard = handle.lock().await;
    match &mut *guard {
        ActiveRemoteSession::Loopback(_) | ActiveRemoteSession::Rdp(_) => {
            browse_local_directory(path)
        }
        ActiveRemoteSession::P2p(live) => {
            let req_id = now_epoch_ms();
            live.session
                .send_message(&SessionMessage::DirectoryListRequest {
                    request_id: req_id,
                    path: path.clone(),
                })
                .await?;
            let resp = live
                .recv_matching(
                    &session_id,
                    &state.session_chats,
                    Duration::from_secs(6),
                    // A reply to an earlier request that timed out must not be shown for this one.
                    |m| {
                        matches!(m, SessionMessage::DirectoryListResponse { request_id, .. }
                            if *request_id == req_id)
                    },
                )
                .await?;
            match resp {
                SessionMessage::DirectoryListResponse {
                    current_path,
                    entries,
                    error,
                    ..
                } => {
                    if let Some(err) = error {
                        return Err(err);
                    }
                    Ok(RemoteDirListingPayload {
                        current_path,
                        entries: entries
                            .into_iter()
                            .map(|e| DirectoryEntryInfo {
                                name: e.name,
                                path: e.path,
                                is_dir: e.is_dir,
                                size_bytes: e.size_bytes,
                                modified_ms: e.modified_ms,
                            })
                            .collect(),
                    })
                }
                other => Err(format!("unexpected remote dir response: {other:?}")),
            }
        }
    }
}

/// Status of a transfer while its file is being hashed, before any byte is sent.
const TRANSFER_PREPARING: &str = "preparing";

const TRANSFER_RUNNING: &str = "running";

/// Waiting for the receiving side to verify the whole-file BLAKE3 digest.
const TRANSFER_VERIFYING: &str = "verifying";

const TRANSFER_CANCELLED_STATUS: &str = "cancelled";

/// Error string a cancelled transfer command returns; the UI shows it as a cancellation.
const TRANSFER_CANCELLED: &str = "TRANSFER_CANCELLED";

/// How often a running transfer pushes `transfer-progress` to the UI.
const TRANSFER_PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// A transfer is abandoned after this long without data. Not a whole-file limit: the old 12s/30s
/// total deadlines cut off every download that took longer.
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// An older host ignores a download request on a QUIC stream; fall back after this long.
const QUIC_DOWNLOAD_FIRST_REPLY: Duration = Duration::from_secs(5);

/// The receiver verifies the whole file before confirming; allow for multi-GB files.
const TRANSFER_VERIFY_TIMEOUT: Duration = Duration::from_secs(180);

/// The UI's transfer id when it is a plausible id, otherwise a fresh one.
fn client_transfer_id(raw: Option<String>) -> String {
    raw.filter(|id| {
        (8..=64).contains(&id.len())
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
    .unwrap_or_else(|| Uuid::new_v4().to_string())
}

/// Live state of one controller-side transfer: kept in `transfer_records` while it runs, pushed to
/// the UI as throttled `transfer-progress` events, and cancellable through `cancel_file_transfer`.
/// Dropped without `finish` (an early `?` return), it records the transfer as failed.
struct TransferTracker {
    state: Arc<Controller>,
    entry: TransferMonitorEntry,
    cancel: Arc<AtomicBool>,
    last_emit: Instant,
    rate_mark: (Instant, u64),
}

impl TransferTracker {
    fn start(state: &Arc<Controller>, entry: TransferMonitorEntry) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        state
            .transfer_cancels
            .lock()
            .insert(entry.transfer_id.clone(), Arc::clone(&cancel));
        let mut tracker = Self {
            state: Arc::clone(state),
            entry,
            cancel,
            last_emit: Instant::now(),
            rate_mark: (Instant::now(), 0),
        };
        tracker.publish();
        tracker
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn set_total(&mut self, total: u64) {
        self.entry.bytes_total = total;
    }

    fn set_status(&mut self, status: &str) {
        self.entry.status = status.to_owned();
        self.publish();
    }

    /// Starts counting again from zero (a fallback path resends the file).
    fn restart(&mut self) {
        self.entry.bytes_transferred = 0;
        self.rate_mark = (Instant::now(), 0);
    }

    fn resume_at(&mut self, bytes: u64) {
        self.entry.bytes_transferred = bytes;
        self.rate_mark = (Instant::now(), bytes);
        self.publish();
    }

    fn add_bytes(&mut self, bytes: u64) {
        self.entry.bytes_transferred = self
            .entry
            .bytes_transferred
            .saturating_add(bytes)
            .min(self.entry.bytes_total.max(self.entry.bytes_transferred));
        if self.last_emit.elapsed() >= TRANSFER_PROGRESS_INTERVAL {
            self.publish();
        }
    }

    fn finish(&mut self, status: &str) {
        self.entry.status = status.to_owned();
        if status == "completed" {
            self.entry.bytes_transferred = self.entry.bytes_total;
        }
        self.entry.rate_bps = 0;
        self.publish();
    }

    fn publish(&mut self) {
        let (mark_at, mark_bytes) = self.rate_mark;
        let dt = mark_at.elapsed().as_secs_f64();
        if dt >= 0.5 && self.entry.status == TRANSFER_RUNNING {
            let instant = (self.entry.bytes_transferred.saturating_sub(mark_bytes)) as f64 / dt;
            let smoothed = if self.entry.rate_bps == 0 {
                instant
            } else {
                0.6 * self.entry.rate_bps as f64 + 0.4 * instant
            };
            self.entry.rate_bps = smoothed as u64;
            self.rate_mark = (Instant::now(), self.entry.bytes_transferred);
        }
        {
            let mut list = self.state.transfer_records.lock();
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.transfer_id == self.entry.transfer_id)
            {
                *existing = self.entry.clone();
            } else {
                list.insert(0, self.entry.clone());
                list.truncate(64);
            }
        }
        self.state.frontend.transfer_progress(&self.entry);
        self.last_emit = Instant::now();
    }
}

impl Drop for TransferTracker {
    fn drop(&mut self) {
        if matches!(
            self.entry.status.as_str(),
            TRANSFER_PREPARING | TRANSFER_RUNNING | TRANSFER_VERIFYING
        ) {
            let status = if self.is_cancelled() {
                TRANSFER_CANCELLED_STATUS
            } else {
                "failed"
            };
            self.finish(status);
        }
        self.state
            .transfer_cancels
            .lock()
            .remove(&self.entry.transfer_id);
    }
}

enum WaitOutcome<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

/// Awaits `fut` for at most `limit`, checking the cancel flag every 250 ms.
async fn wait_cancellable<T>(
    fut: impl std::future::Future<Output = T>,
    limit: Duration,
    cancel: &AtomicBool,
) -> WaitOutcome<T> {
    tokio::pin!(fut);
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return WaitOutcome::Cancelled;
        }
        let tick = (tokio::time::Instant::now() + Duration::from_millis(250)).min(deadline);
        tokio::select! {
            value = &mut fut => return WaitOutcome::Ready(value),
            () = tokio::time::sleep_until(tick) => {
                if tokio::time::Instant::now() >= deadline {
                    return WaitOutcome::TimedOut;
                }
            }
        }
    }
}

enum DownloadStep {
    Continue,
    Done(Result<String, String>),
}

/// Controller side of one download: opens the receiver on the host's offer, writes chunks, and
/// verifies the whole file off the async workers on completion.
struct DownloadReceiver {
    dest: PathBuf,
    active_tid: String,
    rx: Option<ResumableReceiver>,
    acknowledged: bool,
}

impl DownloadReceiver {
    fn new(dest: &str, request_id: u64) -> Self {
        Self {
            dest: PathBuf::from(dest),
            active_tid: format!("dl-{request_id}"),
            rx: None,
            acknowledged: false,
        }
    }

    /// The host answered (heartbeat or offer), so it supports this path.
    fn started(&self) -> bool {
        self.acknowledged || self.rx.is_some()
    }

    fn cancel_message(&self) -> SessionMessage {
        SessionMessage::FileTransferComplete {
            transfer_id: self.active_tid.clone(),
            success: false,
            message: Some("Cancelled by receiver".to_owned()),
        }
    }

    async fn handle(&mut self, msg: SessionMessage, tracker: &mut TransferTracker) -> DownloadStep {
        match msg {
            SessionMessage::FileTransferOffer {
                transfer_id,
                relative_path,
                total_bytes,
                chunk_size,
                total_chunks,
                mtime_unix,
                file_blake3_hex,
                compressed,
            } => {
                self.active_tid = transfer_id.clone();
                tracker.set_total(total_bytes);
                tracker.restart();
                let manifest = FileTransferManifest {
                    transfer_id,
                    relative_path,
                    total_bytes,
                    chunk_size,
                    total_chunks,
                    mtime_unix,
                    file_blake3_hex,
                    compressed,
                };
                match ResumableReceiver::open(&self.dest, manifest) {
                    Ok(rx) => {
                        self.rx = Some(rx);
                        tracker.set_status(TRANSFER_RUNNING);
                        DownloadStep::Continue
                    }
                    Err(e) => {
                        DownloadStep::Done(Err(format!("failed to open local receiver: {e}")))
                    }
                }
            }
            SessionMessage::FileTransferChunk {
                transfer_id,
                chunk_index,
                uncompressed_len,
                chunk_blake3,
                compressed,
                payload,
            } if transfer_id == self.active_tid => {
                if let Some(rx) = self.rx.as_mut() {
                    let wire = TransferChunkWire {
                        chunk_index,
                        uncompressed_len,
                        chunk_blake3,
                        compressed,
                        payload,
                    };
                    if let Err(e) = rx.write_chunk(&wire) {
                        return DownloadStep::Done(Err(format!("chunk verify/write failed: {e}")));
                    }
                    tracker.add_bytes(u64::from(uncompressed_len));
                }
                DownloadStep::Continue
            }
            SessionMessage::FileTransferComplete {
                transfer_id,
                success,
                message,
            } if transfer_id == self.active_tid => {
                if success && self.rx.is_none() && message.as_deref() == Some(FILE_PREPARING_MARKER)
                {
                    // The host is still hashing a large file before its offer.
                    self.acknowledged = true;
                    return DownloadStep::Continue;
                }
                if !success {
                    return DownloadStep::Done(Err(
                        message.unwrap_or_else(|| "Remote host download failed".to_owned())
                    ));
                }
                let Some(rx) = self.rx.take() else {
                    return DownloadStep::Done(Err(
                        "Remote host completed without sending the file".to_owned(),
                    ));
                };
                tracker.set_status(TRANSFER_VERIFYING);
                DownloadStep::Done(
                    match tokio::task::spawn_blocking(move || rx.finalize()).await {
                        Ok(Ok(path)) => Ok(path.display().to_string()),
                        Ok(Err(e)) => Err(format!("BLAKE3 verification failed: {e}")),
                        Err(e) => Err(e.to_string()),
                    },
                )
            }
            _ => DownloadStep::Continue,
        }
    }
}

pub fn cancel_file_transfer(state: &Arc<Controller>, transfer_id: String) -> bool {
    match state.transfer_cancels.lock().get(&transfer_id) {
        Some(flag) => {
            flag.store(true, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// Progress of [`send_file_over_quic`].
pub enum UploadStep {
    Resumed(u64),
    /// This many more bytes of the file are on their way.
    Sent(u64),
    /// Everything is sent; the other side is checking the file.
    Verifying,
}

/// How [`send_file_over_quic`] ended.
#[derive(Debug, PartialEq, Eq)]
pub enum QuicUpload {
    /// The other side confirmed or refused the file.
    Answered {
        success: bool,
        message: Option<String>,
    },
    Cancelled,
    /// The stream failed or nobody answered; another path may still work.
    Unavailable,
}

/// Sends one file on its own QUIC stream, which works the same on direct, relayed and TCP-bridged
/// sessions and does not hold the session's lock.
pub async fn send_file_over_quic(
    peer: &QuicPeerSession,
    link: &Arc<BulkLink>,
    sender: &StreamingFileSender,
    offer_path: &str,
    cancel: &AtomicBool,
    mut on_step: impl FnMut(UploadStep),
) -> Result<QuicUpload, String> {
    let Ok((mut send, mut recv, resume)) = peer.open_file_stream().await else {
        return Ok(QuicUpload::Unavailable);
    };
    // A reliable stream carries 256 KiB chunks: ten times fewer frames and chunk hashes than the
    // 24 KiB chunks the datagram lanes need.
    let sender = sender.with_chunk_size(QUIC_STREAM_CHUNK_SIZE);
    let manifest = sender.manifest();
    let offer = SessionMessage::FileTransferOffer {
        transfer_id: manifest.transfer_id.clone(),
        relative_path: offer_path.to_owned(),
        total_bytes: manifest.total_bytes,
        chunk_size: manifest.chunk_size,
        total_chunks: manifest.total_chunks,
        mtime_unix: manifest.mtime_unix,
        file_blake3_hex: manifest.file_blake3_hex.clone(),
        compressed: manifest.compressed,
    };
    let complete = |success: bool, message: Option<String>| SessionMessage::FileTransferComplete {
        transfer_id: manifest.transfer_id.clone(),
        success,
        message,
    };
    if write_quic_stream_msg(&mut send, &offer).await.is_err() {
        return Ok(QuicUpload::Unavailable);
    }

    // Falling back to a different chunk size mid-stream would truncate the checkpoint.
    let interrupted = || {
        if resume {
            Err("Upload interrupted. Retry the same file to resume.".to_owned())
        } else {
            Ok(QuicUpload::Unavailable)
        }
    };
    let start = if resume {
        match wait_cancellable(
            read_quic_stream_msg(&mut recv),
            TRANSFER_IDLE_TIMEOUT,
            cancel,
        )
        .await
        {
            WaitOutcome::Ready(Ok(Some(SessionMessage::FileResume {
                transfer_id,
                next_chunk,
            }))) if transfer_id == manifest.transfer_id && next_chunk <= manifest.total_chunks => {
                next_chunk
            }
            WaitOutcome::Ready(Ok(Some(SessionMessage::FileTransferComplete {
                transfer_id,
                success: false,
                message,
            }))) if transfer_id == manifest.transfer_id => {
                return Ok(QuicUpload::Answered {
                    success: false,
                    message,
                });
            }
            WaitOutcome::Cancelled => return Ok(QuicUpload::Cancelled),
            _ => return Err("Upload interrupted before resume acknowledgement".into()),
        }
    } else {
        0
    };
    if start > 0 {
        on_step(UploadStep::Resumed(
            (u64::from(start) * u64::from(manifest.chunk_size)).min(manifest.total_bytes),
        ));
    }
    let mut pacer = BulkPacer::new(link);
    for idx in start..manifest.total_chunks {
        if cancel.load(Ordering::Relaxed) {
            let message = Some("Cancelled by sender".to_owned());
            let _ = write_quic_stream_msg(&mut send, &complete(false, message)).await;
            let _ = send.finish();
            return Ok(QuicUpload::Cancelled);
        }
        let chunk = sender
            .read_chunk(idx)
            .map_err(|e| format!("failed reading chunk {idx}: {e}"))?;
        let bytes = u64::from(chunk.uncompressed_len);
        let msg = SessionMessage::FileTransferChunk {
            transfer_id: manifest.transfer_id.clone(),
            chunk_index: chunk.chunk_index,
            uncompressed_len: chunk.uncompressed_len,
            chunk_blake3: chunk.chunk_blake3,
            compressed: chunk.compressed,
            payload: chunk.payload,
        };
        if pacer.write_msg(&mut send, &msg).await.is_err() {
            return interrupted();
        }
        on_step(UploadStep::Sent(bytes));
    }
    drop(pacer);
    if write_quic_stream_msg(&mut send, &complete(true, None))
        .await
        .is_err()
    {
        return interrupted();
    }
    let _ = send.finish();
    on_step(UploadStep::Verifying);
    let answer = read_quic_stream_msg(&mut recv);
    Ok(
        match wait_cancellable(answer, TRANSFER_VERIFY_TIMEOUT, cancel).await {
            WaitOutcome::Ready(Ok(Some(SessionMessage::FileTransferComplete {
                transfer_id,
                success,
                message,
            }))) if transfer_id == manifest.transfer_id => {
                QuicUpload::Answered { success, message }
            }
            WaitOutcome::Cancelled => QuicUpload::Cancelled,
            _ => return interrupted(),
        },
    )
}

pub async fn send_file_to_remote(
    state: &Arc<Controller>,
    session_id: String,
    local_path: String,
    remote_dir: Option<String>,
    transfer_id: Option<String>,
    relative_dir: Option<String>,
) -> Result<String, String> {
    let p = Path::new(&local_path);
    let file_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&local_path)
        .to_owned();

    if session_id.starts_with("ssh-") {
        let bytes = std::fs::read(p).map_err(|e| format!("failed to read local file: {e}"))?;
        let size = bytes.len() as u64;
        let base = remote_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        let dest_path = if base == "/" {
            format!("/{file_name}")
        } else {
            format!("{}/{file_name}", base.trim_end_matches('/'))
        };
        state
            .ssh_manager
            .sftp_write_file(&session_id, &dest_path, &bytes)
            .await
            .map_err(|e| e.to_string())?;
        let host_label = state
            .ssh_manager
            .host_label(&session_id)
            .unwrap_or_else(|| "sftp-remote".to_owned());
        let rec = TransferMonitorEntry {
            transfer_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            peer_device_id: host_label.clone(),
            direction: "upload".to_owned(),
            file_name: file_name.clone(),
            source_path: local_path,
            target_path: dest_path.clone(),
            bytes_total: size,
            bytes_transferred: size,
            status: "completed".to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        };
        {
            let mut list = state.transfer_records.lock();
            list.insert(0, rec);
            list.truncate(64);
        }
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &host_label,
            format!("SFTP upload completed: {file_name} -> {dest_path} ({size} bytes)"),
        );
        return Ok(format!("Uploaded via SFTP to {dest_path}"));
    }

    let transfer_id = client_transfer_id(transfer_id);
    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());

    // The path under the destination folder: the file name, below the sub-folder it had in a
    // folder being sent (`relative_dir`).
    let relative_target = match relative_dir
        .as_deref()
        .map(|d| d.replace('\\', "/").trim_matches('/').to_owned())
        .filter(|d| !d.is_empty())
    {
        Some(dir) => {
            omnidesk_fs::sanitize_relative_path(&dir)
                .map_err(|e| format!("invalid folder in transfer: {e}"))?;
            format!("{dir}/{file_name}")
        }
        None => file_name.clone(),
    };
    // A folder open in the remote pane is where the file goes; without one the host keeps it in
    // its received-files folder.
    let remote_folder = remote_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_owned);
    let offer_path = match &remote_folder {
        Some(dir) => omnidesk_fs::encode_targeted_path(dir, &relative_target),
        None => relative_target.clone(),
    };
    let target_label = match &remote_folder {
        Some(dir) if dir == omnidesk_fs::PASTE_STAGING_TARGET => {
            format!("remote:/paste/{relative_target}")
        }
        Some(dir) => {
            let sep = if dir.contains('\\') { "\\" } else { "/" };
            format!(
                "{}{sep}{}",
                dir.trim_end_matches(['/', '\\']),
                relative_target.replace('/', sep)
            )
        }
        None => format!("remote:/{relative_target}"),
    };
    let size_hint = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut tracker = TransferTracker::start(
        state,
        TransferMonitorEntry {
            transfer_id: transfer_id.clone(),
            session_id: session_id.clone(),
            peer_device_id: peer_id.clone(),
            direction: "upload".to_owned(),
            file_name: file_name.clone(),
            source_path: local_path.clone(),
            target_path: target_label,
            bytes_total: size_hint,
            bytes_transferred: 0,
            status: TRANSFER_PREPARING.to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        },
    );
    // Hashing a multi-GB file takes seconds: keep it off the async workers.
    let sender = {
        let path = p.to_path_buf();
        let tid = transfer_id.clone();
        let rel = relative_target.clone();
        tokio::task::spawn_blocking(move || StreamingFileSender::open(&tid, &path, &rel, 24 * 1024))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("failed to open local file for streaming transfer: {e}"))?
    };
    if tracker.is_cancelled() {
        tracker.finish(TRANSFER_CANCELLED_STATUS);
        return Err(TRANSFER_CANCELLED.to_owned());
    }
    let manifest = sender.manifest().clone();
    let size = manifest.total_bytes;
    tracker.set_total(size);
    tracker.set_status(TRANSFER_RUNNING);
    let cancel_msg = |tid: &str| SessionMessage::FileTransferComplete {
        transfer_id: tid.to_owned(),
        success: false,
        message: Some("Cancelled by sender".to_owned()),
    };

    let session_arc = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "No active session for file upload".to_owned())?;
    let mut final_status = "completed".to_owned();
    let mut result_msg = format!("Uploaded {file_name} ({size} bytes)");
    let mut cancelled = false;

    {
        let arc = session_arc;
        // 1. Prefer lock-free QUIC Multi-Stream Bulk-Plane (works identically over DirectUdp,
        //    BlindRelay, and TCP-WS with BBR flow control and zero RT-Plane mutex contention),
        //    or legacy decoupled Bulk-UDP-Plane for non-QUIC peers.
        let (quic_peer, bulk_lane, bulk_link) = {
            let guard = arc.lock().await;
            if let ActiveRemoteSession::P2p(live) = &*guard {
                // Frames are not polled without a session window; the path may have changed since.
                live.bulk_link.set_path(&live.session.path);
                (
                    live.session.quic_peer(),
                    live.bulk_lane
                        .as_ref()
                        .filter(|l| l.peer_addr().is_some())
                        .cloned(),
                    Some(Arc::clone(&live.bulk_link)),
                )
            } else {
                (None, None, None)
            }
        };

        let mut sent_via_bulk_plane = false;
        if let (Some(peer), Some(link)) = (&quic_peer, &bulk_link) {
            let cancel = Arc::clone(&tracker.cancel);
            let outcome =
                send_file_over_quic(
                    peer,
                    link,
                    &sender,
                    &offer_path,
                    &cancel,
                    |step| match step {
                        UploadStep::Resumed(bytes) => tracker.resume_at(bytes),
                        UploadStep::Sent(bytes) => tracker.add_bytes(bytes),
                        UploadStep::Verifying => tracker.set_status(TRANSFER_VERIFYING),
                    },
                )
                .await?;
            match outcome {
                QuicUpload::Answered { success, message } => {
                    sent_via_bulk_plane = true;
                    if !success {
                        final_status = "failed".to_owned();
                        result_msg = message
                            .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                    } else if let Some(m) = message {
                        result_msg = format!("Saved remotely (QUIC-Stream) at {m}");
                    }
                }
                QuicUpload::Cancelled => cancelled = true,
                QuicUpload::Unavailable => {}
            }
        }

        if !sent_via_bulk_plane
            && !cancelled
            && let (Some(lane), Some(link)) = (bulk_lane, &bulk_link)
        {
            tracker.restart();
            tracker.set_status(TRANSFER_RUNNING);
            let offer_ok = lane
                .send_message(&SessionMessage::FileTransferOffer {
                    transfer_id: manifest.transfer_id.clone(),
                    relative_path: offer_path.clone(),
                    total_bytes: manifest.total_bytes,
                    chunk_size: manifest.chunk_size,
                    total_chunks: manifest.total_chunks,
                    mtime_unix: manifest.mtime_unix,
                    file_blake3_hex: manifest.file_blake3_hex.clone(),
                    compressed: manifest.compressed,
                })
                .await
                .is_ok();

            if offer_ok {
                let mut chunks_ok = true;
                let mut pacer = BulkPacer::new(link);
                for idx in 0..manifest.total_chunks {
                    if tracker.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let ch = sender
                        .read_chunk(idx)
                        .map_err(|e| format!("failed reading chunk {idx}: {e}"))?;
                    let payload_len = ch.payload.len();
                    let raw_len = u64::from(ch.uncompressed_len);
                    if lane
                        .send_message(&SessionMessage::FileTransferChunk {
                            transfer_id: manifest.transfer_id.clone(),
                            chunk_index: ch.chunk_index,
                            uncompressed_len: ch.uncompressed_len,
                            chunk_blake3: ch.chunk_blake3,
                            compressed: ch.compressed,
                            payload: ch.payload,
                        })
                        .await
                        .is_err()
                    {
                        chunks_ok = false;
                        break;
                    }
                    tracker.add_bytes(raw_len);
                    pacer.pace(payload_len).await;
                }
                if cancelled {
                    let _ = lane.send_message(&cancel_msg(&manifest.transfer_id)).await;
                } else if chunks_ok
                    && lane
                        .send_message(&SessionMessage::FileTransferComplete {
                            transfer_id: manifest.transfer_id.clone(),
                            success: true,
                            message: None,
                        })
                        .await
                        .is_ok()
                {
                    tracker.set_status(TRANSFER_VERIFYING);
                    for _round in 0..8 {
                        let reply = match wait_cancellable(
                            lane.recv_message(TRANSFER_VERIFY_TIMEOUT),
                            TRANSFER_VERIFY_TIMEOUT,
                            &tracker.cancel,
                        )
                        .await
                        {
                            WaitOutcome::Ready(reply) => reply,
                            WaitOutcome::Cancelled => {
                                cancelled = true;
                                break;
                            }
                            WaitOutcome::TimedOut => break,
                        };
                        let (tid, success, message) = match reply {
                            Ok(SessionMessage::FileTransferComplete {
                                transfer_id,
                                success,
                                message,
                            }) => (transfer_id, success, message),
                            Ok(_) => continue,
                            Err(_) => break,
                        };
                        if tid != manifest.transfer_id {
                            continue;
                        }
                        if !success
                            && let Some(ref m) = message
                            && let Some(csv) = m.strip_prefix("MISSING_CHUNKS:")
                        {
                            for part in csv.split(',') {
                                if let Ok(idx) = part.trim().parse::<u32>()
                                    && let Ok(ch) = sender.read_chunk(idx)
                                {
                                    let payload_len = ch.payload.len();
                                    let _ = lane
                                        .send_message(&SessionMessage::FileTransferChunk {
                                            transfer_id: manifest.transfer_id.clone(),
                                            chunk_index: ch.chunk_index,
                                            uncompressed_len: ch.uncompressed_len,
                                            chunk_blake3: ch.chunk_blake3,
                                            compressed: ch.compressed,
                                            payload: ch.payload,
                                        })
                                        .await;
                                    pacer.pace(payload_len).await;
                                }
                            }
                            let _ = lane
                                .send_message(&SessionMessage::FileTransferComplete {
                                    transfer_id: manifest.transfer_id.clone(),
                                    success: true,
                                    message: None,
                                })
                                .await;
                            continue;
                        }
                        sent_via_bulk_plane = true;
                        if !success {
                            final_status = "failed".to_owned();
                            result_msg = message
                                .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                        } else if let Some(m) = message {
                            result_msg = format!("Saved remotely (Bulk-UDP) at {m}");
                        }
                        break;
                    }
                }
            }
        }

        // 2. Automatic fallback to primary E2EE session channel if auxiliary UDP port is firewalled
        if !sent_via_bulk_plane && !cancelled {
            let mut guard = arc.lock().await;
            if let ActiveRemoteSession::P2p(live) = &mut *guard {
                tracker.restart();
                tracker.set_status(TRANSFER_RUNNING);
                live.session
                    .send_message(&SessionMessage::FileTransferOffer {
                        transfer_id: manifest.transfer_id.clone(),
                        relative_path: offer_path.clone(),
                        total_bytes: manifest.total_bytes,
                        chunk_size: manifest.chunk_size,
                        total_chunks: manifest.total_chunks,
                        mtime_unix: manifest.mtime_unix,
                        file_blake3_hex: manifest.file_blake3_hex.clone(),
                        compressed: manifest.compressed,
                    })
                    .await?;

                let mut pacer = BulkPacer::new(&live.bulk_link);
                for idx in 0..manifest.total_chunks {
                    if tracker.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let ch = sender
                        .read_chunk(idx)
                        .map_err(|e| format!("failed reading chunk {idx}: {e}"))?;
                    let payload_len = ch.payload.len();
                    let raw_len = u64::from(ch.uncompressed_len);
                    live.session
                        .send_message(&SessionMessage::FileTransferChunk {
                            transfer_id: manifest.transfer_id.clone(),
                            chunk_index: ch.chunk_index,
                            uncompressed_len: ch.uncompressed_len,
                            chunk_blake3: ch.chunk_blake3,
                            compressed: ch.compressed,
                            payload: ch.payload,
                        })
                        .await?;
                    tracker.add_bytes(raw_len);
                    pacer.pace(payload_len).await;
                }

                if cancelled {
                    let _ = live
                        .session
                        .send_message(&cancel_msg(&manifest.transfer_id))
                        .await;
                } else {
                    live.session
                        .send_message(&SessionMessage::FileTransferComplete {
                            transfer_id: manifest.transfer_id.clone(),
                            success: true,
                            message: None,
                        })
                        .await?;
                    tracker.set_status(TRANSFER_VERIFYING);

                    let target_tid = manifest.transfer_id.clone();
                    for _round in 0..4 {
                        let Ok(SessionMessage::FileTransferComplete {
                            success, message, ..
                        }) = live
                            .recv_matching(
                                &session_id,
                                &state.session_chats,
                                Duration::from_secs(10),
                                |m| {
                                    matches!(
                                        m,
                                        SessionMessage::FileTransferComplete { transfer_id, .. }
                                            if *transfer_id == target_tid
                                    )
                                },
                            )
                            .await
                        else {
                            break;
                        };
                        if !success
                            && let Some(ref m) = message
                            && let Some(csv) = m.strip_prefix("MISSING_CHUNKS:")
                        {
                            for part in csv.split(',') {
                                if let Ok(idx) = part.trim().parse::<u32>()
                                    && let Ok(ch) = sender.read_chunk(idx)
                                {
                                    let payload_len = ch.payload.len();
                                    live.session
                                        .send_message(&SessionMessage::FileTransferChunk {
                                            transfer_id: manifest.transfer_id.clone(),
                                            chunk_index: ch.chunk_index,
                                            uncompressed_len: ch.uncompressed_len,
                                            chunk_blake3: ch.chunk_blake3,
                                            compressed: ch.compressed,
                                            payload: ch.payload,
                                        })
                                        .await?;
                                    pacer.pace(payload_len).await;
                                }
                            }
                            live.session
                                .send_message(&SessionMessage::FileTransferComplete {
                                    transfer_id: manifest.transfer_id.clone(),
                                    success: true,
                                    message: None,
                                })
                                .await?;
                            continue;
                        }
                        if !success {
                            final_status = "failed".to_owned();
                            result_msg = message
                                .unwrap_or_else(|| "Remote host rejected file transfer".to_owned());
                        } else if let Some(m) = message {
                            result_msg = format!("Saved remotely at {m}");
                        }
                        break;
                    }
                }
            }
        }
    }

    if cancelled {
        tracker.finish(TRANSFER_CANCELLED_STATUS);
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &peer_id,
            format!("File upload cancelled: {file_name}"),
        );
        return Err(TRANSFER_CANCELLED.to_owned());
    }
    tracker.finish(&final_status);
    state.audit.record(
        now_epoch_ms(),
        AuditKind::SessionAccepted,
        &peer_id,
        format!("File upload {final_status}: {file_name} ({size} bytes)"),
    );
    if final_status == "failed" {
        Err(result_msg)
    } else {
        Ok(result_msg)
    }
}

pub async fn pull_file_from_remote(
    state: &Arc<Controller>,
    session_id: String,
    remote_path: String,
    local_dest_dir: Option<String>,
    transfer_id: Option<String>,
) -> Result<String, String> {
    let file_name = Path::new(&remote_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&remote_path)
        .to_owned();
    let dest = local_dest_dir
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| state.data_dir.join("downloads").display().to_string());

    if session_id.starts_with("ssh-") {
        let bytes = state
            .ssh_manager
            .sftp_read_file(&session_id, &remote_path)
            .await
            .map_err(|e| e.to_string())?;
        let dest_dir_path = Path::new(&dest);
        std::fs::create_dir_all(dest_dir_path)
            .map_err(|e| format!("failed creating local directory: {e}"))?;
        let out_file = dest_dir_path.join(&file_name);
        std::fs::write(&out_file, &bytes)
            .map_err(|e| format!("failed saving downloaded SFTP file: {e}"))?;
        let saved = out_file.display().to_string();
        let size = bytes.len() as u64;
        let host_label = state
            .ssh_manager
            .host_label(&session_id)
            .unwrap_or_else(|| "sftp-remote".to_owned());
        let rec = TransferMonitorEntry {
            transfer_id: format!("sftp-dl-{}", now_epoch_ms()),
            session_id: session_id.clone(),
            peer_device_id: host_label.clone(),
            direction: "download".to_owned(),
            file_name: file_name.clone(),
            source_path: remote_path,
            target_path: saved.clone(),
            bytes_total: size,
            bytes_transferred: size,
            status: "completed".to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        };
        {
            let mut list = state.transfer_records.lock();
            list.insert(0, rec);
            list.truncate(64);
        }
        state.audit.record(
            now_epoch_ms(),
            AuditKind::SessionAccepted,
            &host_label,
            format!("SFTP download completed: {file_name} -> {saved}"),
        );
        return Ok(format!("Downloaded via SFTP to {saved}"));
    }

    let peer_id = state
        .session_meta
        .lock()
        .get(&session_id)
        .map(|m| m.peer_device_id.clone())
        .unwrap_or_else(|| "remote".to_owned());

    let session_arc = state
        .sessions
        .lock()
        .get(&session_id)
        .cloned()
        .ok_or_else(|| "No active session for file download".to_owned())?;

    let transfer_id = client_transfer_id(transfer_id);
    let mut tracker = TransferTracker::start(
        state,
        TransferMonitorEntry {
            transfer_id,
            session_id: session_id.clone(),
            peer_device_id: peer_id.clone(),
            direction: "download".to_owned(),
            file_name: file_name.clone(),
            source_path: remote_path.clone(),
            target_path: dest.clone(),
            bytes_total: 0,
            bytes_transferred: 0,
            status: TRANSFER_PREPARING.to_owned(),
            started_at_ms: now_epoch_ms(),
            rate_bps: 0,
        },
    );
    let cancel = Arc::clone(&tracker.cancel);
    let req_id = now_epoch_ms();
    let request = SessionMessage::FileDownloadRequest {
        request_id: req_id,
        remote_path: remote_path.clone(),
    };

    let (quic_peer, bulk_lane, _receiving) = {
        let guard = session_arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &*guard {
            (
                live.session.quic_peer(),
                live.bulk_lane
                    .as_ref()
                    .filter(|l| l.peer_addr().is_some())
                    .cloned(),
                Some(live.bulk_link.receiving()),
            )
        } else {
            (None, None, None)
        }
    };

    // `None` while the next path should be tried; `Some` once the download succeeded or failed.
    let mut outcome: Option<Result<String, String>> = None;

    // 1. QUIC bulk stream: the host serves it on its own task in 256 KiB chunks. An older host
    //    ignores the request, which shows as no reply within `QUIC_DOWNLOAD_FIRST_REPLY`.
    if let Some(qp) = quic_peer
        && let Ok((mut q_send, mut q_recv, resume)) = qp.open_file_stream().await
        && write_quic_stream_msg(&mut q_send, &request).await.is_ok()
    {
        let mut rx = DownloadReceiver::new(&dest, req_id);
        loop {
            let limit = if rx.started() {
                TRANSFER_IDLE_TIMEOUT
            } else {
                QUIC_DOWNLOAD_FIRST_REPLY
            };
            match wait_cancellable(read_quic_stream_msg(&mut q_recv), limit, &cancel).await {
                WaitOutcome::Ready(Ok(Some(msg))) => {
                    let offer = resume && matches!(msg, SessionMessage::FileTransferOffer { .. });
                    if let DownloadStep::Done(res) = rx.handle(msg, &mut tracker).await {
                        outcome = Some(res);
                        break;
                    }
                    if offer && let Some(file) = &rx.rx {
                        let checkpoint = SessionMessage::FileResume {
                            transfer_id: rx.active_tid.clone(),
                            next_chunk: file.resume_index(),
                        };
                        tracker.resume_at(file.resumed_bytes());
                        if write_quic_stream_msg(&mut q_send, &checkpoint)
                            .await
                            .is_err()
                        {
                            outcome = Some(Err("Download interrupted. Retry to resume.".into()));
                            break;
                        }
                    }
                }
                WaitOutcome::Cancelled => {
                    outcome = Some(Err(TRANSFER_CANCELLED.to_owned()));
                    break;
                }
                _ if resume && rx.rx.is_some() => {
                    outcome = Some(Err(
                        "Download interrupted. Retry the same file to resume.".into()
                    ));
                    break;
                }
                _ => break,
            }
        }
        let _ = q_send.finish();
    }

    // 2. Bulk-UDP lane: the host streams from a background task.
    if outcome.is_none()
        && let Some(lane) = bulk_lane
        && lane.send_message(&request).await.is_ok()
    {
        let mut rx = DownloadReceiver::new(&dest, req_id);
        loop {
            match wait_cancellable(
                lane.recv_message(TRANSFER_IDLE_TIMEOUT),
                TRANSFER_IDLE_TIMEOUT,
                &cancel,
            )
            .await
            {
                WaitOutcome::Ready(Ok(msg)) => {
                    if let DownloadStep::Done(res) = rx.handle(msg, &mut tracker).await {
                        outcome = Some(res);
                        break;
                    }
                }
                WaitOutcome::Cancelled => {
                    let _ = lane.send_message(&rx.cancel_message()).await;
                    outcome = Some(Err(TRANSFER_CANCELLED.to_owned()));
                    break;
                }
                _ => {
                    // Stop the host's lane task before falling back to the session channel.
                    let _ = lane.send_message(&rx.cancel_message()).await;
                    break;
                }
            }
        }
    }

    // 3. Primary E2EE session channel.
    if outcome.is_none() {
        let mut guard = session_arc.lock().await;
        if let ActiveRemoteSession::P2p(live) = &mut *guard {
            live.session.send_message(&request).await?;
            let mut rx = DownloadReceiver::new(&dest, req_id);
            let mut last_rx = Instant::now();
            loop {
                if cancel.load(Ordering::Relaxed) {
                    let _ = live.session.send_message(&rx.cancel_message()).await;
                    outcome = Some(Err(TRANSFER_CANCELLED.to_owned()));
                    break;
                }
                let next_msg = live
                    .recv_matching(
                        &session_id,
                        &state.session_chats,
                        Duration::from_millis(500),
                        |m| {
                            matches!(
                                m,
                                SessionMessage::FileTransferOffer { .. }
                                    | SessionMessage::FileTransferChunk { .. }
                                    | SessionMessage::FileTransferComplete { .. }
                            )
                        },
                    )
                    .await;
                match next_msg {
                    Ok(msg) => {
                        last_rx = Instant::now();
                        if let DownloadStep::Done(res) = rx.handle(msg, &mut tracker).await {
                            outcome = Some(res);
                            break;
                        }
                    }
                    Err(e) if e.starts_with("timed out") => {
                        if last_rx.elapsed() >= TRANSFER_IDLE_TIMEOUT {
                            outcome = Some(Err(format!(
                                "download timed out: no data for {}s",
                                TRANSFER_IDLE_TIMEOUT.as_secs()
                            )));
                            break;
                        }
                    }
                    Err(e) => {
                        outcome = Some(Err(e));
                        break;
                    }
                }
            }
        } else {
            outcome = Some(Err(
                "Current session mode does not host P2P file transfers".to_owned()
            ));
        }
    }

    match outcome.unwrap_or_else(|| Err("download failed".to_owned())) {
        Ok(saved_path) => {
            tracker.entry.target_path = saved_path.clone();
            tracker.finish("completed");
            state.audit.record(
                now_epoch_ms(),
                AuditKind::SessionAccepted,
                &peer_id,
                format!("File download completed: {file_name} -> {saved_path}"),
            );
            Ok(format!("Downloaded to {saved_path}"))
        }
        Err(err) => {
            let cancelled = err == TRANSFER_CANCELLED;
            tracker.finish(if cancelled {
                TRANSFER_CANCELLED_STATUS
            } else {
                "failed"
            });
            state.audit.record(
                now_epoch_ms(),
                AuditKind::SessionAccepted,
                &peer_id,
                format!(
                    "File download {}: {file_name}",
                    if cancelled { "cancelled" } else { "failed" }
                ),
            );
            Err(err)
        }
    }
}

pub fn list_directory_entries(path: Option<String>) -> Result<Vec<DirectoryEntryInfo>, String> {
    let target = match path.filter(|s| !s.trim().is_empty()) {
        Some(p) => p,
        None => default_browse_dir().display().to_string(),
    };
    list_directory_or_drives(&target)
        .map(|(_, entries)| entries)
        .map_err(|e| e.to_string())
}

/// Answer of [`transfer_speed`].
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferSpeedStatus {
    pub speed: TransferSpeed,
    /// The files being sent in the session; `None` when there are none.
    pub sending: Option<SendPace>,
}

/// How fast files are sent, and how the ones of a session are doing. `speed` changes it first,
/// also for files that are already on their way.
pub fn transfer_speed(
    state: &Arc<Controller>,
    speed: Option<TransferSpeed>,
    session_id: Option<String>,
) -> TransferSpeedStatus {
    if let Some(speed) = speed {
        *state.transfer_speed.write() = speed;
    }
    let link = session_id.and_then(|id| state.bulk_links.lock().get(&id)?.upgrade());
    TransferSpeedStatus {
        speed: *state.transfer_speed.read(),
        sending: link.map(|link| link.pace()).filter(|pace| pace.kbps > 0),
    }
}
