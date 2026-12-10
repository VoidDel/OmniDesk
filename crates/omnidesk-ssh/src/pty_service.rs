//! Persistent host PTY session service with 1 MiB circular scrollback replay and resize redraw.

use parking_lot::Mutex;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use thiserror::Error;
use uuid::Uuid;

use crate::DEFAULT_PTY_RING_BYTES;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("PTY session not found: {0}")]
    SessionNotFound(String),
    #[error("PTY operation failed: {0}")]
    Backend(String),
}

/// Bounded circular byte buffer retaining the latest `capacity` bytes of terminal output.
pub struct RingScrollback {
    capacity: usize,
    buf: VecDeque<u8>,
    total_written: u64,
}

impl RingScrollback {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1024);
        Self {
            capacity: cap,
            buf: VecDeque::with_capacity(cap.min(65_536)),
            total_written: 0,
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.buf.len() >= self.capacity {
                self.buf.pop_front();
            }
            self.buf.push_back(b);
        }
        self.total_written += bytes.len() as u64;
    }

    pub fn snapshot(&self) -> (Vec<u8>, u64) {
        let out: Vec<u8> = self.buf.iter().copied().collect();
        (out, self.total_written)
    }

    /// Reads only new bytes appended since `cursor_offset`; if cursor fell behind the ring,
    /// returns the entire retained 1 MiB scrollback buffer.
    pub fn read_since(&self, cursor_offset: u64) -> (Vec<u8>, u64) {
        let oldest_offset = self.total_written.saturating_sub(self.buf.len() as u64);
        if cursor_offset <= oldest_offset {
            return self.snapshot();
        }
        if cursor_offset >= self.total_written {
            return (Vec::new(), self.total_written);
        }
        let skip = (cursor_offset - oldest_offset) as usize;
        let out: Vec<u8> = self.buf.iter().skip(skip).copied().collect();
        (out, self.total_written)
    }
}

/// A running shell, whichever process hosts it.
pub trait ShellControl: Send {
    fn write_input(&mut self, data: &[u8]) -> std::io::Result<()>;
    fn resize(&mut self, cols: u16, rows: u16) -> std::io::Result<()>;
    fn is_running(&mut self) -> bool;
    fn kill(&mut self);
}

pub struct SpawnedShell {
    pub name: String,
    pub output: Box<dyn Read + Send>,
    pub control: Box<dyn ShellControl>,
}

/// Starts a shell: columns, rows and the program (`None` for the default shell).
pub type ShellSpawner = fn(u16, u16, Option<&str>) -> Result<SpawnedShell, String>;

static SHELL_SPAWNER: std::sync::OnceLock<ShellSpawner> = std::sync::OnceLock::new();

/// Replaces how interactive shells start. The Windows agent runs as SYSTEM and uses this to
/// start them as the logged-in user.
pub fn set_shell_spawner(spawner: ShellSpawner) {
    let _ = SHELL_SPAWNER.set(spawner);
}

struct LocalShell {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
}

impl ShellControl for LocalShell {
    fn write_input(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.writer.write_all(data)?;
        self.writer.flush()
    }

    fn resize(&mut self, cols: u16, rows: u16) -> std::io::Result<()> {
        self.master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(std::io::Error::other)
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().is_ok_and(|status| status.is_none())
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
    }
}

/// Starts a shell in this process's own account.
pub fn spawn_local_shell(
    cols: u16,
    rows: u16,
    program: Option<&str>,
    args: &[&str],
) -> Result<SpawnedShell, String> {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: rows.max(10),
            cols: cols.max(20),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| e.to_string())?;
    let name = match program {
        Some(program) => program.to_owned(),
        None if cfg!(windows) => "powershell.exe".to_owned(),
        None => std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_owned()),
    };
    let mut cmd = CommandBuilder::new(&name);
    cmd.args(args);
    if cfg!(windows)
        && let Ok(home) = std::env::var("USERPROFILE")
    {
        cmd.cwd(home);
    }
    let child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    drop(pair.slave);
    Ok(SpawnedShell {
        name,
        output: pair.master.try_clone_reader().map_err(|e| e.to_string())?,
        control: Box::new(LocalShell {
            writer: pair.master.take_writer().map_err(|e| e.to_string())?,
            master: pair.master,
            child,
        }),
    })
}

struct PtySessionHandle {
    shell_name: String,
    control: Mutex<Box<dyn ShellControl>>,
    scrollback: Arc<Mutex<RingScrollback>>,
    reader_eof: Arc<AtomicBool>,
}

/// Manages persistent host shell PTY sessions that survive transient network disconnects.
#[derive(Default)]
pub struct PersistentPtyManager {
    sessions: Mutex<HashMap<String, Arc<PtySessionHandle>>>,
}

impl PersistentPtyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spawn_shell(
        &self,
        cols: u16,
        rows: u16,
        custom_program: Option<(&str, &[&str])>,
    ) -> Result<String, PtyError> {
        let (session_id, _, _) = self.open_or_attach_shell(None, cols, rows, custom_program)?;
        Ok(session_id)
    }

    /// Opens a new PTY shell or re-attaches to an existing live session with `requested_id`,
    /// returning `(session_id, shell_name, reattached)`.
    pub fn open_or_attach_shell(
        &self,
        requested_id: Option<&str>,
        cols: u16,
        rows: u16,
        custom_program: Option<(&str, &[&str])>,
    ) -> Result<(String, String, bool), PtyError> {
        if let Some(req_id) = requested_id.map(str::trim).filter(|s| !s.is_empty()) {
            let existing = self.sessions.lock().get(req_id).cloned();
            if let Some(handle) = existing {
                let alive = handle.control.lock().is_running();
                if alive {
                    let _ = self.resize_with_redraw(req_id, cols, rows);
                    return Ok((req_id.to_owned(), handle.shell_name.clone(), true));
                }
                self.sessions.lock().remove(req_id);
            }
        }

        let (cols, rows) = (cols.max(20), rows.max(10));
        let shell = match (custom_program, SHELL_SPAWNER.get()) {
            (program, Some(spawner)) => spawner(cols, rows, program.map(|(p, _)| p)),
            (program, None) => {
                let (name, args) = program.map_or((None, &[][..]), |(p, args)| (Some(p), args));
                spawn_local_shell(cols, rows, name, args)
            }
        }
        .map_err(PtyError::Backend)?;
        let SpawnedShell {
            name: shell_name,
            output: mut reader,
            control,
        } = shell;

        let scrollback = Arc::new(Mutex::new(RingScrollback::new(DEFAULT_PTY_RING_BYTES)));
        let reader_eof = Arc::new(AtomicBool::new(false));
        let ring_clone = Arc::clone(&scrollback);
        let eof_clone = Arc::clone(&reader_eof);
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                ring_clone.lock().push_bytes(&buf[..n]);
            }
            eof_clone.store(true, Ordering::Release);
        });

        let session_id = requested_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
        self.sessions.lock().insert(
            session_id.clone(),
            Arc::new(PtySessionHandle {
                shell_name: shell_name.clone(),
                control: Mutex::new(control),
                scrollback,
                reader_eof,
            }),
        );
        Ok((session_id, shell_name, false))
    }

    pub fn write_input(&self, session_id: &str, data: &[u8]) -> Result<(), PtyError> {
        let handle = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| PtyError::SessionNotFound(session_id.to_owned()))?;
        handle
            .control
            .lock()
            .write_input(data)
            .map_err(|e| PtyError::Backend(e.to_string()))
    }

    pub fn read_output(&self, session_id: &str, cursor: u64) -> Result<(Vec<u8>, u64), PtyError> {
        let handle = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| PtyError::SessionNotFound(session_id.to_owned()))?;
        let ring = handle.scrollback.lock();
        Ok(ring.read_since(cursor))
    }

    pub fn is_active(&self, session_id: &str) -> bool {
        let handle = self.sessions.lock().get(session_id).cloned();
        let Some(h) = handle else {
            return false;
        };
        if h.reader_eof.load(Ordering::Acquire) {
            return false;
        }
        h.control.lock().is_running()
    }

    /// Two-phase resize redraw so full-screen TUIs (`htop`, `vim`, `tmux`) repaint cleanly on reattach.
    pub fn resize_with_redraw(
        &self,
        session_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), PtyError> {
        let handle = self
            .sessions
            .lock()
            .get(session_id)
            .cloned()
            .ok_or_else(|| PtyError::SessionNotFound(session_id.to_owned()))?;
        let mut control = handle.control.lock();
        let rows = rows.max(10);
        control
            .resize(cols.saturating_sub(1).max(20), rows)
            .and_then(|()| control.resize(cols.max(20), rows))
            .map_err(|e| PtyError::Backend(e.to_string()))
    }

    pub fn close_session(&self, session_id: &str) -> bool {
        if let Some(handle) = self.sessions.lock().remove(session_id) {
            handle.control.lock().kill();
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::time::Duration;

    #[test]
    fn ring_scrollback_caps_at_capacity_and_tracks_cursor() {
        let mut ring = RingScrollback::new(1024);
        ring.push_bytes(&vec![b'A'; 800]);
        let (first, cur1) = ring.read_since(0);
        assert_eq!(first.len(), 800);
        assert_eq!(cur1, 800);

        ring.push_bytes(&vec![b'B'; 500]);
        let (delta, cur2) = ring.read_since(cur1);
        assert_eq!(delta.len(), 500);
        assert_eq!(cur2, 1300);

        // Reconnecting from cursor 0 replays the retained 1024-byte tail!
        let (replay, _) = ring.read_since(0);
        assert_eq!(replay.len(), 1024);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_pty_spawns_command_and_replays_scrollback() {
        let mgr = PersistentPtyManager::new();
        let sid = mgr
            .spawn_shell(
                80,
                24,
                Some(("/bin/sh", &["-c", "printf omnidesk-pty-ready"])),
            )
            .expect("spawn pty");

        let mut collected = String::new();
        let mut cursor = 0;
        for _ in 0..30 {
            let (bytes, next) = mgr.read_output(&sid, cursor).expect("read");
            cursor = next;
            collected.push_str(&String::from_utf8_lossy(&bytes));
            if collected.contains("omnidesk-pty-ready") {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(collected.contains("omnidesk-pty-ready"));

        // Reconnecting from cursor 0 replays full output even after process finished!
        let (replayed, _) = mgr.read_output(&sid, 0).expect("replay");
        assert!(String::from_utf8_lossy(&replayed).contains("omnidesk-pty-ready"));
        assert!(mgr.close_session(&sid));
    }
}
