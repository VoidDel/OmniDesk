//! Wayland desktops (GNOME, KDE): screen and input through `xdg-desktop-portal`.
//!
//! The portal asks the person at the computer once and returns a token; with the token later
//! sessions start without asking. Frames come from PipeWire through a `gst-launch-1.0` child, so
//! nothing links against PipeWire and the program still starts on systems without it.

use ashpd::desktop::remote_desktop::{
    Axis, DeviceType, KeyState, RemoteDesktop, SelectDevicesOptions,
};
use ashpd::desktop::screencast::{
    CursorMode, Screencast, SelectSourcesOptions, SourceType, Stream,
};
use ashpd::desktop::{PersistMode, Session};
use omnidesk_proto::DisplayInfoWire;
use std::io::{BufRead as _, BufReader, Read as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::wayland_capture::{raw_video_size, uinput_writable};
use crate::{CapturedRgbaFrame, FrameSource};

/// The tools that read PipeWire are not installed.
pub const GSTREAMER_MISSING: &str = "GSTREAMER_MISSING";
/// Nobody has allowed screen sharing yet, or the dialog is still open.
pub const PERMISSION_PENDING: &str = "SCREEN_PERMISSION_PENDING";

const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(6);

static TOKEN_FILE: OnceLock<PathBuf> = OnceLock::new();
static ACTIVE: Mutex<Weak<PortalDesktop>> = Mutex::new(Weak::new());
/// One permission dialog at a time.
static STARTING: AtomicBool = AtomicBool::new(false);
static CONTROL_DENIED: AtomicBool = AtomicBool::new(false);
static NOT_REMEMBERED: AtomicBool = AtomicBool::new(false);

/// Where the portal's restore token is kept. Without it every session asks again.
pub fn set_token_file(path: PathBuf) {
    let _ = TOKEN_FILE.set(path);
}

/// Whether screen sharing was allowed for good. The portal may still ask again, for example
/// after the monitors changed.
pub fn permission_saved() -> bool {
    load_token().is_some()
}

/// The next session asks the person again.
pub fn forget_permission() {
    if let Some(path) = TOKEN_FILE.get() {
        let _ = std::fs::remove_file(path);
    }
}

/// The person shared the screen but did not allow mouse and keyboard.
pub fn control_denied() -> bool {
    CONTROL_DENIED.load(Ordering::Relaxed)
}

/// This desktop shares the screen but cannot remember the permission.
pub fn asks_every_time() -> bool {
    NOT_REMEMBERED.load(Ordering::Relaxed)
}

fn load_token() -> Option<String> {
    let text = std::fs::read_to_string(TOKEN_FILE.get()?).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn remember(token: Option<&str>) {
    NOT_REMEMBERED.store(token.is_none(), Ordering::Relaxed);
    if let Some(token) = token {
        save_token(token);
    }
}

fn save_token(token: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let Some(path) = TOKEN_FILE.get() else {
        return;
    };
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(token.as_bytes()));
    if let Err(e) = written {
        tracing::warn!(error = %e, "The screen sharing permission could not be saved");
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the packages needed to read the screen are installed.
pub fn tools_installed() -> bool {
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if !INSTALLED.load(Ordering::Relaxed) {
        let found = Command::new("gst-inspect-1.0")
            .args(["--exists", "pipewiresrc"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        INSTALLED.store(found, Ordering::Relaxed);
    }
    INSTALLED.load(Ordering::Relaxed)
}

/// Input for the portal. Buttons and keys use Linux evdev codes.
#[derive(Debug, Clone, Copy)]
pub enum PortalInput {
    /// A position as fractions of the shown monitor.
    MoveTo {
        x: f64,
        y: f64,
    },
    MoveBy {
        dx: f64,
        dy: f64,
    },
    Button {
        code: i32,
        pressed: bool,
    },
    Scroll {
        horizontal: i32,
        vertical: i32,
    },
    Key {
        code: i32,
        pressed: bool,
    },
}

enum Request {
    OpenPipeWire(mpsc::Sender<Result<OwnedFd, String>>),
    Input(PortalInput),
}

#[derive(Debug, Clone)]
struct Monitor {
    node: u32,
    origin: (i32, i32),
    /// In the compositor's units, which are what pointer positions use.
    size: (i32, i32),
}

/// A running portal session. The screen indicator of the desktop goes away when the last
/// reference is dropped.
pub struct PortalDesktop {
    monitors: Vec<Monitor>,
    shown: AtomicUsize,
    can_control: bool,
    closed: Arc<AtomicBool>,
    requests: UnboundedSender<Request>,
}

impl PortalDesktop {
    /// Joins the running session or starts one. Without a saved permission the desktop shows a
    /// dialog; `wait` limits how long to wait for the answer. An answer that comes later is
    /// still saved for the next session.
    pub fn open(wait: Duration) -> Result<Arc<Self>, String> {
        if let Some(active) = lock(&ACTIVE).upgrade()
            && !active.closed.load(Ordering::Relaxed)
        {
            return Ok(active);
        }
        if !tools_installed() {
            return Err(GSTREAMER_MISSING.to_owned());
        }
        if STARTING.swap(true, Ordering::AcqRel) {
            return Err(PERMISSION_PENDING.to_owned());
        }
        let (ready_tx, ready_rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("omnidesk-portal".to_owned())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => runtime.block_on(run_session(ready_tx)),
                    Err(e) => {
                        STARTING.store(false, Ordering::Release);
                        let _ = ready_tx.send(Err(e.to_string()));
                    }
                }
            });
        if let Err(e) = spawned {
            STARTING.store(false, Ordering::Release);
            return Err(e.to_string());
        }
        ready_rx
            .recv_timeout(wait)
            .map_err(|_| PERMISSION_PENDING.to_owned())?
    }

    /// Whether the person also allowed mouse and keyboard.
    pub fn can_control(&self) -> bool {
        self.can_control
    }

    pub fn send(&self, input: PortalInput) -> Result<(), String> {
        self.requests
            .send(Request::Input(input))
            .map_err(|_| "the screen sharing session has ended".to_owned())
    }

    fn open_pipewire(&self) -> Result<OwnedFd, String> {
        let (tx, rx) = mpsc::channel();
        self.requests
            .send(Request::OpenPipeWire(tx))
            .map_err(|_| "the screen sharing session has ended".to_owned())?;
        rx.recv_timeout(Duration::from_secs(5))
            .map_err(|_| "the portal does not answer".to_owned())?
    }
}

/// The two kinds of session. Desktops without the remote desktop portal (wlroots) can still
/// share the screen.
enum Kind {
    Control(RemoteDesktop, Session<RemoteDesktop>),
    View(Session<Screencast>),
}

struct Started {
    cast: Screencast,
    kind: Kind,
    monitors: Vec<Monitor>,
    can_control: bool,
}

async fn run_session(ready: mpsc::Sender<Result<Arc<PortalDesktop>, String>>) {
    let started = start_session().await;
    let started = match started {
        Ok(started) => started,
        Err(e) => {
            STARTING.store(false, Ordering::Release);
            tracing::warn!(error = %e, "The desktop portal did not start screen sharing");
            let _ = ready.send(Err(e));
            return;
        }
    };
    let (requests, queue) = unbounded_channel();
    let closed = Arc::new(AtomicBool::new(false));
    let desktop = Arc::new(PortalDesktop {
        monitors: started.monitors.clone(),
        shown: AtomicUsize::new(0),
        can_control: started.can_control,
        closed: Arc::clone(&closed),
        requests,
    });
    CONTROL_DENIED.store(
        matches!(started.kind, Kind::Control(..)) && !desktop.can_control,
        Ordering::Relaxed,
    );
    tracing::info!(
        monitors = desktop.monitors.len(),
        control = desktop.can_control,
        "Screen sharing through the desktop portal"
    );
    *lock(&ACTIVE) = Arc::downgrade(&desktop);
    STARTING.store(false, Ordering::Release);
    // When the caller gave up waiting, this drops the only reference and the session ends below.
    let shared = Arc::downgrade(&desktop);
    let _ = ready.send(Ok(desktop));
    serve(&started, queue, &shared).await;
    closed.store(true, Ordering::Relaxed);
    let _ = match &started.kind {
        Kind::Control(_, session) => session.close().await,
        Kind::View(session) => session.close().await,
    };
}

async fn start_session() -> Result<Started, String> {
    let text = |e: ashpd::Error| e.to_string();
    // Not ashpd's shared connection: that one would belong to the runtime that used it first.
    let bus = ashpd::zbus::Connection::session()
        .await
        .map_err(|e| format!("no session bus: {e}"))?;
    let cast = Screencast::with_connection(bus.clone())
        .await
        .map_err(text)?;
    let token = load_token();
    let mut sources = SelectSourcesOptions::default()
        .set_sources(SourceType::MONITOR)
        .set_multiple(true);
    if cast
        .available_cursor_modes()
        .await
        .is_ok_and(|modes| modes.contains(CursorMode::EMBEDDED))
    {
        sources = sources.set_cursor_mode(CursorMode::EMBEDDED);
    }

    let control = match RemoteDesktop::with_connection(bus).await {
        // Version 1 cannot remember the permission. With access to /dev/uinput a plain screen
        // cast, which can, is the better choice.
        Ok(portal) if portal.version() >= 2 || !uinput_writable() => {
            let devices = portal.available_device_types().await.unwrap_or_default();
            devices
                .contains(DeviceType::KEYBOARD | DeviceType::POINTER)
                .then_some(portal)
        }
        _ => None,
    };
    if let Some(portal) = control {
        let session = portal
            .create_session(Default::default())
            .await
            .map_err(text)?;
        let mut devices =
            SelectDevicesOptions::default().set_devices(DeviceType::KEYBOARD | DeviceType::POINTER);
        if portal.version() >= 2 {
            devices = devices
                .set_persist_mode(PersistMode::ExplicitlyRevoked)
                .set_restore_token(token.as_deref());
        }
        portal
            .select_devices(&session, devices)
            .await
            .and_then(|request| request.response())
            .map_err(text)?;
        cast.select_sources(&session, sources)
            .await
            .and_then(|request| request.response())
            .map_err(text)?;
        let answer = portal
            .start(&session, None, Default::default())
            .await
            .and_then(|request| request.response())
            .map_err(text)?;
        remember(answer.restore_token());
        return Ok(Started {
            monitors: monitors(answer.streams())?,
            can_control: answer
                .devices()
                .contains(DeviceType::KEYBOARD | DeviceType::POINTER),
            cast,
            kind: Kind::Control(portal, session),
        });
    }

    let session = cast
        .create_session(Default::default())
        .await
        .map_err(text)?;
    if cast.version() >= 4 {
        sources = sources
            .set_persist_mode(PersistMode::ExplicitlyRevoked)
            .set_restore_token(token.as_deref());
    }
    cast.select_sources(&session, sources)
        .await
        .and_then(|request| request.response())
        .map_err(text)?;
    let answer = cast
        .start(&session, None, Default::default())
        .await
        .and_then(|request| request.response())
        .map_err(text)?;
    remember(answer.restore_token());
    Ok(Started {
        monitors: monitors(answer.streams())?,
        can_control: false,
        cast,
        kind: Kind::View(session),
    })
}

fn monitors(streams: &[Stream]) -> Result<Vec<Monitor>, String> {
    let found: Vec<Monitor> = streams
        .iter()
        .map(|stream| Monitor {
            node: stream.pipe_wire_node_id(),
            origin: stream.position().unwrap_or((0, 0)),
            size: stream.size().unwrap_or((1920, 1080)),
        })
        .collect();
    if found.is_empty() {
        return Err("no monitor was selected".to_owned());
    }
    Ok(found)
}

/// Answers requests until the last [`PortalDesktop`] is gone or the desktop ends the session.
async fn serve(
    started: &Started,
    mut queue: UnboundedReceiver<Request>,
    desktop: &Weak<PortalDesktop>,
) {
    while let Some(request) = queue.recv().await {
        match request {
            Request::OpenPipeWire(reply) => {
                let opened = match &started.kind {
                    Kind::Control(_, session) => {
                        started
                            .cast
                            .open_pipe_wire_remote(session, Default::default())
                            .await
                    }
                    Kind::View(session) => {
                        started
                            .cast
                            .open_pipe_wire_remote(session, Default::default())
                            .await
                    }
                };
                let ended = opened.is_err();
                let _ = reply.send(opened.map_err(|e| e.to_string()));
                if ended {
                    return;
                }
            }
            Request::Input(input) => {
                let Kind::Control(portal, session) = &started.kind else {
                    continue;
                };
                let shown = desktop
                    .upgrade()
                    .map_or(0, |desktop| desktop.shown.load(Ordering::Relaxed));
                let monitor = started.monitors.get(shown).unwrap_or(&started.monitors[0]);
                if let Err(e) = inject(portal, session, monitor, input).await {
                    tracing::warn!(error = %e, "The desktop refused input; screen sharing has ended");
                    return;
                }
            }
        }
    }
}

async fn inject(
    portal: &RemoteDesktop,
    session: &Session<RemoteDesktop>,
    monitor: &Monitor,
    input: PortalInput,
) -> Result<(), ashpd::Error> {
    let state = |pressed| {
        if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        }
    };
    match input {
        PortalInput::MoveTo { x, y } => {
            let at = |part: f64, size: i32| part.clamp(0.0, 1.0) * f64::from((size - 1).max(0));
            portal
                .notify_pointer_motion_absolute(
                    session,
                    monitor.node,
                    at(x, monitor.size.0),
                    at(y, monitor.size.1),
                    Default::default(),
                )
                .await
        }
        PortalInput::MoveBy { dx, dy } => {
            portal
                .notify_pointer_motion(session, dx, dy, Default::default())
                .await
        }
        PortalInput::Button { code, pressed } => {
            portal
                .notify_pointer_button(session, code, state(pressed), Default::default())
                .await
        }
        PortalInput::Scroll {
            horizontal,
            vertical,
        } => {
            if vertical != 0 {
                portal
                    .notify_pointer_axis_discrete(
                        session,
                        Axis::Vertical,
                        vertical,
                        Default::default(),
                    )
                    .await?;
            }
            if horizontal != 0 {
                portal
                    .notify_pointer_axis_discrete(
                        session,
                        Axis::Horizontal,
                        horizontal,
                        Default::default(),
                    )
                    .await?;
            }
            Ok(())
        }
        PortalInput::Key { code, pressed } => {
            portal
                .notify_keyboard_keycode(session, code, state(pressed), Default::default())
                .await
        }
    }
}

/// The newest picture of one monitor.
#[derive(Default)]
struct Latest {
    size: (u32, u32),
    rgba: Vec<u8>,
    serial: u64,
    ended: bool,
}

type SharedLatest = Arc<(Mutex<Latest>, Condvar)>;

/// A `gst-launch-1.0` child that turns one PipeWire stream into raw RGBA frames.
struct Reader {
    child: Child,
    latest: SharedLatest,
}

impl Reader {
    fn start(desktop: &PortalDesktop, node: u32) -> Result<Self, String> {
        let remote = desktop.open_pipewire()?;
        let (frames, out) = std::io::pipe().map_err(|e| e.to_string())?;
        // SAFETY: a plain fcntl on a descriptor we own; a smaller pipe also works.
        unsafe {
            libc::fcntl(out.as_raw_fd(), libc::F_SETPIPE_SZ, 1 << 20);
        }
        let inherited = [remote.as_raw_fd(), out.as_raw_fd()];
        let mut command = Command::new("gst-launch-1.0");
        command
            // -v prints the negotiated size, which the raw frames do not carry.
            .args(["-v", "pipewiresrc"])
            .arg(format!("fd={}", inherited[0]))
            .arg(format!("path={node}"))
            .args(["do-timestamp=true", "!", "queue", "leaky=downstream"])
            .args(["max-size-buffers=2", "!", "videoconvert", "!"])
            .args(["video/x-raw,format=RGBA", "!", "fdsink", "sync=false"])
            .arg(format!("fd={}", inherited[1]))
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                for fd in inherited {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("gst-launch-1.0 did not start: {e}"))?;
        drop((remote, out));
        let log = child.stdout.take().ok_or("no output from gst-launch-1.0")?;
        let latest = SharedLatest::default();
        let (size_tx, size_rx) = mpsc::channel();
        let sizes = std::thread::Builder::new()
            .name("omnidesk-screen-size".to_owned())
            .spawn(move || watch_size(log, &size_tx));
        let shared = Arc::clone(&latest);
        let pictures = std::thread::Builder::new()
            .name("omnidesk-screen".to_owned())
            .spawn(move || read_frames(frames, &size_rx, &shared));
        if let Some(e) = sizes.err().or(pictures.err()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e.to_string());
        }
        Ok(Self { child, latest })
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Reports the size the last element settled on, and every change of it.
fn watch_size(log: impl std::io::Read, sizes: &mpsc::Sender<(u32, u32)>) {
    for line in BufReader::new(log).lines().map_while(Result::ok) {
        if line.contains("GstFdSink")
            && let Some(size) = raw_video_size(&line)
            && sizes.send(size).is_err()
        {
            return;
        }
    }
}

fn read_frames(
    mut frames: std::io::PipeReader,
    sizes: &mpsc::Receiver<(u32, u32)>,
    shared: &SharedLatest,
) {
    let (latest, arrived) = &**shared;
    if let Ok(size) = sizes.recv_timeout(FIRST_FRAME_TIMEOUT) {
        let mut buffer = vec![0u8; size.0 as usize * size.1 as usize * 4];
        while frames.read_exact(&mut buffer).is_ok() {
            // Another size means that frame boundaries moved; the capture starts over.
            if sizes.try_iter().any(|changed| changed != size) {
                break;
            }
            let mut slot = lock(latest);
            if slot.rgba.len() != buffer.len() {
                slot.rgba.resize(buffer.len(), 0);
            }
            std::mem::swap(&mut slot.rgba, &mut buffer);
            slot.size = size;
            slot.serial += 1;
            arrived.notify_all();
        }
    }
    lock(latest).ended = true;
    arrived.notify_all();
}

/// Frames of a Wayland desktop, shared through the portal.
pub struct PortalFrameSource {
    desktop: Arc<PortalDesktop>,
    reader: Option<(usize, Reader)>,
    seen: u64,
    /// Pixel size per monitor once known; until then the compositor's size.
    sizes: Vec<(u32, u32)>,
    rgba: Vec<u8>,
}

impl PortalFrameSource {
    pub fn open(desktop: Arc<PortalDesktop>) -> Result<Self, String> {
        let sizes = desktop
            .monitors
            .iter()
            .map(|m| (m.size.0.max(1) as u32, m.size.1.max(1) as u32))
            .collect();
        let mut source = Self {
            desktop,
            reader: None,
            seen: 0,
            sizes,
            rgba: Vec::new(),
        };
        source.next_frame(0, true)?;
        Ok(source)
    }

    /// Copies the newest frame to `self.rgba` and returns its size, with `false` when it was
    /// returned before.
    fn next_frame(&mut self, display: usize, force: bool) -> Result<((u32, u32), bool), String> {
        let monitor = self
            .desktop
            .monitors
            .get(display)
            .ok_or("no such monitor")?
            .clone();
        let stale = match &self.reader {
            Some((shown, reader)) => *shown != display || lock(&reader.latest.0).ended,
            None => true,
        };
        if stale {
            self.reader = None;
            let reader = Reader::start(&self.desktop, monitor.node)?;
            self.reader = Some((display, reader));
            self.seen = 0;
            self.desktop.shown.store(display, Ordering::Relaxed);
        }
        let Some((_, reader)) = &self.reader else {
            return Err("no screen reader".to_owned());
        };
        let (latest, arrived) = &*reader.latest;
        let mut slot = lock(latest);
        let deadline = Instant::now() + FIRST_FRAME_TIMEOUT;
        while slot.serial == 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if slot.ended || left.is_zero() {
                return Err("the desktop sends no picture".to_owned());
            }
            slot = arrived
                .wait_timeout(slot, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let fresh = slot.serial != self.seen;
        if fresh || force {
            self.rgba.clear();
            self.rgba.extend_from_slice(&slot.rgba);
        }
        self.seen = slot.serial;
        self.sizes[display] = slot.size;
        Ok((slot.size, fresh || force))
    }
}

impl FrameSource for PortalFrameSource {
    fn displays(&self) -> Vec<DisplayInfoWire> {
        self.desktop
            .monitors
            .iter()
            .zip(&self.sizes)
            .enumerate()
            .map(|(index, (monitor, &(width, height)))| DisplayInfoWire {
                id: index as u32,
                name: format!("Monitor {}", index + 1),
                x: monitor.origin.0,
                y: monitor.origin.1,
                width,
                height,
                scale: width as f32 / monitor.size.0.max(1) as f32,
                primary: index == 0,
            })
            .collect()
    }

    fn capture_rgba(&mut self, display_id: u32) -> Result<(u32, u32, Vec<u8>), String> {
        let ((width, height), _) = self.next_frame(display_id as usize, true)?;
        Ok((width, height, self.rgba.clone()))
    }

    fn capture_rgba_if_changed(
        &mut self,
        display_id: u32,
        force_frame: bool,
    ) -> Result<CapturedRgbaFrame<'_>, String> {
        let ((width, height), changed) = self.next_frame(display_id as usize, force_frame)?;
        let picture = changed.then_some(std::borrow::Cow::Borrowed(self.rgba.as_slice()));
        Ok((width, height, picture))
    }
}
