//! The service process: keeps an agent running in the session on screen.

use super::process::{TokenProcess, active_session, system_token};
use super::{ARG_AGENT, SERVICE_NAME, service_data_dir};
use std::ffi::OsString;
use std::io::{BufRead as _, BufReader};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RegDeleteKeyValueW, RegGetValueW,
    RegSetKeyValueW,
};
use windows::core::w;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

/// The agent prints this line to ask for Ctrl+Alt+Del.
pub const SAS_REQUEST: &str = "SAS";

enum Event {
    Stop,
    SessionChanged,
}

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Runs under the service control manager until it asks to stop.
pub fn run() -> Result<(), String> {
    if !super::process::is_system() {
        return Err("only Windows starts the service".to_owned());
    }
    crate::logging::init(&service_data_dir()?.join("logs"), "service");
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("not started by the service control manager: {e}"))
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = serve() {
        tracing::error!(error = %e, "Service failed");
    }
}

fn serve() -> Result<(), windows_service::Error> {
    let (events_tx, events) = channel();
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = events_tx.send(Event::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::SessionChange(_) => {
            let _ = events_tx.send(Event::SessionChanged);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let report = |current_state, controls_accepted, wait_hint| {
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint,
            process_id: None,
        })
    };
    report(
        ServiceState::Running,
        ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::SESSION_CHANGE,
        Duration::ZERO,
    )?;
    tracing::info!("Service running");
    let agent = supervise(&events);
    report(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        Duration::from_secs(10),
    )?;
    if let Some(mut agent) = agent {
        agent.process.stop(AGENT_GRACE);
    }
    tracing::info!("Service stopped");
    report(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        Duration::ZERO,
    )
}

/// Time an agent gets to say goodbye to its controllers.
const AGENT_GRACE: Duration = Duration::from_secs(3);

struct Agent {
    process: TokenProcess,
    session: u32,
    started: Instant,
}

/// Waits longer after each quick failure, so a broken agent does not keep the computer busy.
struct Backoff(Duration);

impl Backoff {
    const FIRST: Duration = Duration::from_secs(1);
    const LAST: Duration = Duration::from_secs(60);

    fn after_run(&mut self, lasted: Duration) -> Duration {
        if lasted >= Duration::from_secs(60) {
            self.0 = Self::FIRST;
        }
        let wait = self.0;
        self.0 = (self.0 * 2).min(Self::LAST);
        wait
    }
}

/// Runs until a stop request and returns the agent that is still running.
fn supervise(events: &Receiver<Event>) -> Option<Agent> {
    let mut agent: Option<Agent> = None;
    let mut backoff = Backoff(Backoff::FIRST);
    let mut not_before = Instant::now();
    loop {
        let target = active_session();
        if let Some(current) = &mut agent {
            if !current.process.is_running() {
                let lasted = current.started.elapsed();
                let wait = backoff.after_run(lasted);
                tracing::warn!(session = current.session, ?lasted, ?wait, "Agent ended");
                not_before = Instant::now() + wait;
                agent = None;
            } else if target.is_some_and(|session| session != current.session) {
                tracing::info!(from = current.session, to = ?target, "Active session changed");
                current.process.stop(AGENT_GRACE);
                agent = None;
            }
        }
        if agent.is_none()
            && Instant::now() >= not_before
            && let Some(session) = target
        {
            match start_agent(session) {
                Ok(process) => {
                    tracing::info!(session, "Agent started");
                    agent = Some(Agent {
                        process,
                        session,
                        started: Instant::now(),
                    });
                }
                Err(e) => {
                    let wait = backoff.after_run(Duration::ZERO);
                    tracing::error!(session, error = %e, ?wait, "Cannot start the agent");
                    not_before = Instant::now() + wait;
                }
            }
        }
        match events.recv_timeout(Duration::from_secs(1)) {
            Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => return agent,
            // Windows reports a switch in several steps; look again once it has settled.
            Ok(Event::SessionChanged) => std::thread::sleep(Duration::from_millis(300)),
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

fn start_agent(session: u32) -> Result<TokenProcess, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut process = TokenProcess::spawn(&system_token(session)?, &exe, &[ARG_AGENT])?;
    if let Some(stdout) = process.stdout.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line.trim() == SAS_REQUEST
                    && let Err(e) = send_ctrl_alt_del()
                {
                    tracing::warn!(error = %e, "Ctrl+Alt+Del failed");
                }
            }
        });
    }
    Ok(process)
}

/// Windows takes Ctrl+Alt+Del from a service only when a policy says so. It is set for the
/// moment of the call; a value an administrator chose is left alone.
fn send_ctrl_alt_del() -> Result<(), String> {
    const ALLOW_SERVICES: u32 = 1;
    let key = w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
    let name = w!("SoftwareSASGeneration");
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: `value` is as large as `size` says.
    let found = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key,
            name,
            RRF_RT_REG_DWORD,
            None,
            Some(std::ptr::from_mut(&mut value).cast()),
            Some(&mut size),
        )
    };
    if found == ERROR_SUCCESS {
        return if value & ALLOW_SERVICES != 0 {
            omnidesk_input::send_sas_from_service()
        } else {
            Err("a policy on this computer forbids it".to_owned())
        };
    }
    if found != ERROR_FILE_NOT_FOUND {
        return Err(format!("reading the policy failed: {}", found.0));
    }
    // SAFETY: the value is a DWORD of the stated size; only this thread touches the key.
    unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key,
            name,
            REG_DWORD.0,
            Some(std::ptr::from_ref(&ALLOW_SERVICES).cast()),
            size_of::<u32>() as u32,
        )
        .ok()
        .map_err(|e| format!("setting the policy failed: {e}"))?;
        let result = omnidesk_input::send_sas_from_service();
        let _ = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key, name);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crashing_agent_is_retried_less_and_less_often() {
        let mut backoff = Backoff(Backoff::FIRST);
        let quick = Duration::from_secs(2);
        let waits: Vec<u64> = (0..8).map(|_| backoff.after_run(quick).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        // It ran well for a while, so this is a new problem.
        assert_eq!(backoff.after_run(Duration::from_secs(600)).as_secs(), 1);
    }
}
