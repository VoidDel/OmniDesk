//! The text clipboard, kept in step with the host's in both directions.
//!
//! The host sends its clipboard when it changes. This side does the same with the local one, so
//! text copied on either computer pastes on the other with the ordinary keys. Before, local text
//! went over only from the toolbar, and Ctrl+V on the remote pasted whatever it held before.

use super::Controller;
use super::input::send_session_clipboard;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;

/// Longest text sent, as on the host.
pub const MAX_CLIPBOARD_TEXT: usize = 64 * 1024;
/// How often the local clipboard is read.
const LOCAL_POLL: Duration = Duration::from_millis(500);

/// What one session last saw on each side, so neither sends back what the other just sent.
#[derive(Default)]
pub struct ClipboardSync {
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    /// The local clipboard when last read.
    local: Option<String>,
    /// The text the host sent last.
    remote: Option<String>,
}

impl ClipboardSync {
    /// Text from the host, about to go on the local clipboard.
    pub fn note_remote(&self, text: &str) {
        self.seen.lock().remote = Some(text.to_owned());
    }

    /// The local clipboard as just read (`None`: no text): the text to send, if it changed and
    /// is not what the host sent. Changes are tracked against the last read rather than the last
    /// send, so a read racing a host update sees only the older text, already handled.
    pub fn local_change(&self, current: Option<String>) -> Option<String> {
        let current = current?;
        let mut seen = self.seen.lock();
        if seen.local.as_deref() == Some(current.as_str()) {
            return None;
        }
        seen.local = Some(current.clone());
        let send = !current.is_empty()
            && current.len() <= MAX_CLIPBOARD_TEXT
            && seen.remote.as_deref() != Some(current.as_str());
        send.then_some(current)
    }

    /// Starts from what the local clipboard holds now, which stays local: only text copied
    /// during the session goes to the host, as the host sends only what is copied there.
    fn start(&self, current: Option<String>) {
        self.seen.lock().local = current;
    }
}

async fn read_local_text() -> Option<String> {
    tokio::task::spawn_blocking(|| omnidesk_fs::get_system_clipboard_text().ok())
        .await
        .ok()
        .flatten()
}

/// Sends the local clipboard to the host whenever it changes, until the session ends.
pub(super) fn spawn_clipboard_watch(
    state: Arc<Controller>,
    session_id: String,
    sync: Arc<ClipboardSync>,
) {
    let runtime = state.runtime.clone();
    runtime.spawn(async move {
        sync.start(read_local_text().await);
        loop {
            tokio::time::sleep(LOCAL_POLL).await;
            if !state.clipboard_syncs.lock().contains_key(&session_id) {
                break;
            }
            if let Some(text) = sync.local_change(read_local_text().await) {
                let _ = send_session_clipboard(&state, session_id.clone(), text).await;
            }
        }
    });
}

/// Sends the local clipboard now if it changed since the last read, as Ctrl+V does before
/// pressing the keys, so text copied a moment ago is what pastes. Returns whether it sent.
pub async fn sync_session_clipboard_now(
    state: &Arc<Controller>,
    session_id: String,
) -> Result<bool, String> {
    let Some(sync) = state.clipboard_syncs.lock().get(&session_id).cloned() else {
        return Ok(false);
    };
    let Some(text) = sync.local_change(read_local_text().await) else {
        return Ok(false);
    };
    send_session_clipboard(state, session_id, text).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    #[test]
    fn sends_only_text_copied_during_the_session() {
        let sync = ClipboardSync::default();
        sync.start(some("before"));
        assert_eq!(sync.local_change(some("before")), None);
        assert_eq!(sync.local_change(some("copied")), some("copied"));
        assert_eq!(sync.local_change(some("copied")), None, "sent once");
        assert_eq!(sync.local_change(None), None, "no text on the clipboard");
        assert_eq!(sync.local_change(some("")), None);
        assert_eq!(
            sync.local_change(Some("x".repeat(MAX_CLIPBOARD_TEXT + 1))),
            None
        );
    }

    #[test]
    fn does_not_send_back_what_the_host_sent() {
        let sync = ClipboardSync::default();
        sync.start(some("local"));
        sync.note_remote("from host");
        // A read just before the host's text went on the clipboard: nothing new.
        assert_eq!(sync.local_change(some("local")), None);
        assert_eq!(sync.local_change(some("from host")), None);
        // Copying the earlier local text again sends it.
        assert_eq!(sync.local_change(some("local")), some("local"));
    }
}
