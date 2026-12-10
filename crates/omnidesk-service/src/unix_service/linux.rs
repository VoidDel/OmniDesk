//! The systemd service: follows the session on screen and runs the agent that belongs to it.

use super::control::{
    ARG_AGENT, ARG_BACKGROUND, ELEVATION_CANCELLED, Owner, SERVICE_COMMAND_FAILED,
    SERVICE_OTHER_OWNER, own_program, run_tool,
};
use super::sessions::{Candidate, Desktop, Environment, Session, desktop_environment};
use super::unit::{RUNTIME_DIR_NAME, service_unit, unit_owner};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const UNIT: &str = "omnidesk.service";
const UNIT_FILE: &str = "/etc/systemd/system/omnidesk.service";
/// Holds a copy of the program when the original is in a folder a user can write to.
const PROGRAM_DIR: &str = "/opt/omnidesk-service";
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const LOGIN_STATE_DIR: &str = "/run/omnidesk-service/login";
pub const LOG_DIR: &str = "/var/log/omnidesk";
/// Where the desktop app keeps its data, below the home folder.
pub const DATA_DIR_IN_HOME: &str = ".local/share/omnidesk";

static STOP: AtomicBool = AtomicBool::new(false);

pub fn installed_owner() -> Option<u32> {
    unit_owner(&std::fs::read_to_string(UNIT_FILE).ok()?)
}

pub fn is_running(owner: u32) -> bool {
    std::fs::read_to_string(owner_file()).is_ok_and(|text| text.trim() == owner.to_string())
}

fn owner_file() -> PathBuf {
    Path::new("/run").join(RUNTIME_DIR_NAME).join("owner")
}

/// The service runs the agent only while its desktop is on screen.
pub fn session_on_screen() -> bool {
    true
}

pub fn run_elevated(args: &[&str]) -> Result<(), String> {
    let output = Command::new("pkexec")
        .arg(own_program()?)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            tracing::error!(error = %e, "pkexec did not start");
            SERVICE_COMMAND_FAILED.to_owned()
        })?;
    if output.status.success() {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    tracing::error!(status = %output.status, %reason, "Service command failed");
    Err(match output.status.code() {
        // The dialog was closed, or the password was wrong.
        Some(126 | 127) => ELEVATION_CANCELLED,
        _ if reason.ends_with(SERVICE_OTHER_OWNER) => SERVICE_OTHER_OWNER,
        _ => SERVICE_COMMAND_FAILED,
    }
    .to_owned())
}

pub fn install(owner: &Owner) -> Result<(), String> {
    let program = protected_program()?;
    let unit = service_unit(&program, owner.user.uid, &owner.data_dir);
    std::fs::write(UNIT_FILE, unit).map_err(|e| format!("{UNIT_FILE}: {e}"))?;
    run_tool("systemctl", &["daemon-reload"])?;
    run_tool("systemctl", &["enable", UNIT])?;
    // Also puts a new version or another data folder into use.
    run_tool("systemctl", &["restart", UNIT])
}

pub fn uninstall() -> Result<(), String> {
    if Path::new(UNIT_FILE).exists() {
        run_tool("systemctl", &["disable", "--now", UNIT])?;
        std::fs::remove_file(UNIT_FILE).map_err(|e| format!("{UNIT_FILE}: {e}"))?;
        run_tool("systemctl", &["daemon-reload"])?;
    }
    match std::fs::remove_dir_all(PROGRAM_DIR) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{PROGRAM_DIR}: {e}")),
        _ => Ok(()),
    }
}

/// The program root will run. Anyone who can replace that file would become root, so a program
/// in a folder of a user is copied to where only root can write.
fn protected_program() -> Result<PathBuf, String> {
    let program = own_program()?
        .canonicalize()
        .map_err(|e| format!("this program cannot be found: {e}"))?;
    if program.ancestors().all(only_root_can_write) {
        return Ok(program);
    }
    let name = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.file_name()?.to_owned()))
        .ok_or("this program has no name")?;
    let dir = Path::new(PROGRAM_DIR).join("bin");
    let (copy, staged) = (dir.join(name), dir.join("new"));
    let replace = || -> std::io::Result<()> {
        std::fs::create_dir_all(&dir)?;
        std::fs::copy(&program, &staged)?;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
        // A running program cannot be written to, but its name can move to another file.
        std::fs::rename(&staged, &copy)
    };
    replace().map_err(|e| format!("{}: {e}", copy.display()))?;
    // SELinux systems let services start only files labelled as programs.
    let _ = run_tool("restorecon", &["-R", PROGRAM_DIR]);
    Ok(copy)
}

fn only_root_can_write(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|meta| meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

/// Starts the app outside the service, which would otherwise take it along when it ends.
pub fn start_app_command(program: &Path) -> Command {
    let mut command = Command::new("systemd-run");
    command.args(["--user", "--collect", "--quiet"]);
    for name in [
        "DISPLAY",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
    ] {
        if let Ok(value) = std::env::var(name) {
            command.arg(format!("--setenv={name}={value}"));
        }
    }
    command.arg(program).arg(ARG_BACKGROUND);
    command
}

struct Agent {
    child: Child,
    session: String,
    started: Instant,
}

impl Agent {
    /// Gives the agent time to tell its controllers.
    fn stop(mut self) {
        if let Ok(pid) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: the child has not been waited for, so the ID still belongs to it.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

extern "C" fn on_stop_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// The service itself. Returns when systemd stops it.
pub fn supervise(owner: &Owner) -> Result<(), String> {
    crate::logging::init(Path::new(LOG_DIR), "service");
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(signal, on_stop_signal as *const () as libc::sighandler_t) };
    }
    let program = own_program()?;
    std::fs::write(owner_file(), owner.user.uid.to_string()).map_err(|e| e.to_string())?;

    let mut agent: Option<Agent> = None;
    let mut pause = Duration::ZERO;
    let mut not_before = Instant::now();
    let mut reported = String::new();
    while !STOP.load(Ordering::Relaxed) {
        let session = active_session();
        let wanted = session
            .as_ref()
            .and_then(|session| Some((session, session.desktop(owner.user.uid)?)));
        match agent.take() {
            Some(old) if wanted.is_none_or(|(session, _)| session.id != old.session) => {
                tracing::info!(session = %old.session, "The session left the screen");
                old.stop();
            }
            Some(mut running) => match running.child.try_wait() {
                Ok(None) => agent = Some(running),
                ended => {
                    // Failing again right away is of no use to anybody.
                    pause = if running.started.elapsed() > Duration::from_secs(60) {
                        Duration::from_secs(2)
                    } else {
                        (pause * 2).clamp(Duration::from_secs(2), Duration::from_secs(60))
                    };
                    not_before = Instant::now() + pause;
                    tracing::warn!(?ended, retry_secs = pause.as_secs(), "The agent ended");
                }
            },
            None => {}
        }
        let mut problem = String::new();
        if let Some((session, desktop)) = wanted {
            if agent.is_none() && Instant::now() >= not_before {
                match start_agent(&program, owner, session, desktop) {
                    Ok(child) => {
                        tracing::info!(session = %session.id, ?desktop, "Agent started");
                        agent = Some(Agent {
                            child,
                            session: session.id.clone(),
                            started: Instant::now(),
                        });
                    }
                    Err(e) => problem = e,
                }
            }
        } else if session.is_some_and(|session| session.is_wayland_login_screen()) {
            "the login screen runs on Wayland and cannot be shown".clone_into(&mut problem);
        }
        // A desktop that is just starting is not ready for a moment; say it only once.
        if problem != reported {
            if !problem.is_empty() {
                tracing::warn!(%problem, "No remote access at the moment");
            }
            reported = problem;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if let Some(agent) = agent {
        agent.stop();
    }
    tracing::info!("Service stopped");
    Ok(())
}

fn start_agent(
    program: &Path,
    owner: &Owner,
    session: &Session,
    desktop: Desktop,
) -> Result<Child, String> {
    let env = environment_of(session)
        .ok_or_else(|| format!("the desktop of session {} is not ready", session.id))?;
    let mut command = Command::new(program);
    command
        .arg(ARG_AGENT)
        .arg(owner.user.uid.to_string())
        .arg(&owner.data_dir)
        .stdin(Stdio::null())
        .env_clear()
        .env("PATH", DEFAULT_PATH);
    if let Ok(level) = std::env::var("RUST_LOG") {
        command.env("RUST_LOG", level);
    }
    match desktop {
        Desktop::Owner => {
            let runtime_dir = format!("/run/user/{}", owner.user.uid);
            command
                .env(
                    "DBUS_SESSION_BUS_ADDRESS",
                    format!("unix:path={runtime_dir}/bus"),
                )
                .env("XDG_RUNTIME_DIR", runtime_dir)
                .envs(env)
                .current_dir(if owner.user.home.is_dir() {
                    owner.user.home.as_path()
                } else {
                    Path::new("/")
                });
            owner.user.run_as(&mut command);
        }
        Desktop::LoginScreen => {
            // This one runs as root: take nothing from the greeter but how to reach its screen.
            let display = env
                .into_iter()
                .filter(|(name, _)| matches!(name.as_str(), "DISPLAY" | "XAUTHORITY"));
            command.envs(display).env("HOME", "/root").current_dir("/");
        }
    }
    command
        .env("XDG_SESSION_ID", &session.id)
        .env("XDG_SESSION_TYPE", &session.kind)
        .spawn()
        .map_err(|e| format!("the agent did not start: {e}"))
}

fn loginctl(args: &[&str]) -> Option<String> {
    let output = Command::new("loginctl")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The session on the computer's own screen.
fn active_session() -> Option<Session> {
    let answer = loginctl(&["show-seat", "seat0", "-p", "ActiveSession"])?;
    let id = answer.trim().strip_prefix("ActiveSession=")?;
    if id.is_empty() {
        return None;
    }
    let details = loginctl(&[
        "show-session",
        id,
        "-p",
        "User",
        "-p",
        "Type",
        "-p",
        "Class",
    ])?;
    Session::parse(id, &details)
}

fn environment_of(session: &Session) -> Option<Environment> {
    let processes = std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                && entry.metadata().is_ok_and(|meta| meta.uid() == session.uid)
        })
        .filter_map(|entry| {
            Some(Candidate {
                cgroup: std::fs::read_to_string(entry.path().join("cgroup")).unwrap_or_default(),
                environ: std::fs::read(entry.path().join("environ")).ok()?,
            })
        });
    desktop_environment(session, processes).or_else(|| wayland_socket(session))
}

/// The compositor's socket, when no program of the session has told its name.
fn wayland_socket(session: &Session) -> Option<Environment> {
    if session.kind != "wayland" {
        return None;
    }
    let name = std::fs::read_dir(format!("/run/user/{}", session.uid))
        .ok()?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .find(|name| name.starts_with("wayland-") && !name.ends_with(".lock"))?;
    Some(vec![("WAYLAND_DISPLAY".to_owned(), name)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_in_a_users_folder_is_not_trusted() {
        assert!(only_root_can_write(Path::new("/usr")));
        assert!(!only_root_can_write(Path::new("/tmp")));
        let own = tempfile::tempdir().unwrap();
        std::fs::set_permissions(own.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!only_root_can_write(own.path()));
    }

    #[test]
    fn systemd_accepts_the_unit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(UNIT);
        std::fs::write(
            &file,
            service_unit(Path::new("/bin/true"), 1000, Path::new("/home/a b/100%")),
        )
        .unwrap();
        let checked = Command::new("systemd-analyze")
            .arg("verify")
            .arg(&file)
            .output();
        // Not every Linux has systemd.
        let Ok(checked) = checked else { return };
        let report = String::from_utf8_lossy(&checked.stderr).into_owned();
        let about_us: Vec<&str> = report.lines().filter(|l| l.contains(UNIT)).collect();
        assert!(about_us.is_empty(), "{report}");
    }
}
