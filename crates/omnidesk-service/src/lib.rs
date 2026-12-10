//! Cross-platform unattended service manifests, OS login/desktop session tracker, and local IPC handler.

pub mod host_runtime;
pub mod logging;
#[cfg(windows)]
pub mod win_service;

use omnidesk_privacy::{PrivacyManager, PrivacyState};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopSessionPhase {
    LoginScreen,
    ActiveUser { username: String, seat_id: String },
    LockedScreen { username: String, seat_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceSpec {
    pub service_name: String,
    pub display_name: String,
    pub binary_path: String,
    pub start_type: String,
    pub account: String,
}

pub fn generate_systemd_unit(binary_path: &str) -> String {
    format!(
        "[Unit]\n\
Description=OmniDesk Unattended Remote Access Daemon\n\
After=network-online.target graphical.target\n\
Wants=network-online.target\n\n\
[Service]\n\
Type=simple\n\
ExecStart={binary_path}\n\
Restart=always\n\
RestartSec=2\n\
OOMScoreAdjust=-500\n\n\
[Install]\n\
WantedBy=multi-user.target graphical.target\n"
    )
}

pub fn generate_macos_launch_daemon(binary_path: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.omnidesk.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>{binary_path}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#
    )
}

pub fn generate_macos_launch_agent(binary_path: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.omnidesk.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>{binary_path}</string>
    <string>--session-agent</string>
  </array>
  <key>LimitLoadToSessionType</key>
  <array>
    <string>Aqua</string>
    <string>LoginWindow</string>
  </array>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
"#
    )
}

pub fn generate_windows_service_spec(binary_path: &str) -> WindowsServiceSpec {
    WindowsServiceSpec {
        service_name: "OmniDeskService".to_owned(),
        display_name: "OmniDesk Unattended Access Service".to_owned(),
        binary_path: binary_path.to_owned(),
        start_type: "SERVICE_AUTO_START".to_owned(),
        account: "LocalSystem".to_owned(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ServiceIpcRequest {
    GetStatus,
    SetUnattended {
        enabled: bool,
    },
    TransitionDesktopSession {
        phase: DesktopSessionPhase,
    },
    SetPrivacy {
        session_id: u64,
        enabled: bool,
        now_ms: u64,
    },
    EmergencyRestorePrivacy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusSnapshot {
    pub service: String,
    pub ready: bool,
    pub unattended_enabled: bool,
    pub session_phase: DesktopSessionPhase,
    pub worker_generation: u64,
    pub privacy_state: PrivacyState,
}

pub struct ServiceSupervisor {
    unattended_enabled: RwLock<bool>,
    session_phase: RwLock<DesktopSessionPhase>,
    worker_generation: RwLock<u64>,
    privacy: PrivacyManager,
}

impl Default for ServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceSupervisor {
    pub fn new() -> Self {
        Self {
            unattended_enabled: RwLock::new(true),
            session_phase: RwLock::new(DesktopSessionPhase::LoginScreen),
            worker_generation: RwLock::new(1),
            privacy: PrivacyManager::with_system_adapter(),
        }
    }

    pub fn snapshot(&self) -> ServiceStatusSnapshot {
        ServiceStatusSnapshot {
            service: "omnidesk-service".to_owned(),
            ready: true,
            unattended_enabled: *self.unattended_enabled.read(),
            session_phase: self.session_phase.read().clone(),
            worker_generation: *self.worker_generation.read(),
            privacy_state: self.privacy.state(),
        }
    }

    pub fn handle_ipc(&self, req: ServiceIpcRequest) -> Result<ServiceStatusSnapshot, String> {
        match req {
            ServiceIpcRequest::GetStatus => {}
            ServiceIpcRequest::SetUnattended { enabled } => {
                *self.unattended_enabled.write() = enabled;
            }
            ServiceIpcRequest::TransitionDesktopSession { phase } => {
                let mut cur = self.session_phase.write();
                if *cur != phase {
                    *cur = phase;
                    // Rebind the per-desktop capture/input worker across login/lock boundaries.
                    *self.worker_generation.write() += 1;
                }
            }
            ServiceIpcRequest::SetPrivacy {
                session_id,
                enabled,
                now_ms,
            } => {
                if enabled {
                    self.privacy
                        .activate(session_id, now_ms)
                        .map_err(|e| e.to_string())?;
                } else {
                    self.privacy
                        .deactivate(session_id)
                        .map_err(|e| e.to_string())?;
                }
            }
            ServiceIpcRequest::EmergencyRestorePrivacy => {
                self.privacy
                    .trigger_local_emergency_restore()
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(self.snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_manifests_contain_expected_targets_and_labels() {
        let unit = generate_systemd_unit("/usr/bin/omnidesk-service");
        assert!(unit.contains("ExecStart=/usr/bin/omnidesk-service"));
        assert!(unit.contains("Restart=always"));

        let agent = generate_macos_launch_agent(
            "/Applications/OmniDesk.app/Contents/MacOS/omnidesk-service",
        );
        assert!(agent.contains("LoginWindow"));
        assert!(agent.contains("Aqua"));

        let win = generate_windows_service_spec(r"C:\Program Files\OmniDesk\omnidesk-service.exe");
        assert_eq!(win.service_name, "OmniDeskService");
    }

    #[test]
    fn supervisor_rebinds_worker_across_login_lock_and_manages_privacy() {
        let sup = ServiceSupervisor::new();
        assert_eq!(sup.snapshot().worker_generation, 1);

        let snap = sup
            .handle_ipc(ServiceIpcRequest::TransitionDesktopSession {
                phase: DesktopSessionPhase::ActiveUser {
                    username: "alice".to_owned(),
                    seat_id: "seat0".to_owned(),
                },
            })
            .expect("transition to active user");
        assert_eq!(snap.worker_generation, 2);

        let snap = sup
            .handle_ipc(ServiceIpcRequest::SetPrivacy {
                session_id: 77,
                enabled: true,
                now_ms: 1_000,
            })
            .expect("enable privacy");
        assert!(matches!(
            snap.privacy_state,
            PrivacyState::Active {
                owner_session_id: 77,
                ..
            }
        ));

        let snap = sup
            .handle_ipc(ServiceIpcRequest::EmergencyRestorePrivacy)
            .expect("emergency restore");
        assert_eq!(snap.privacy_state, PrivacyState::Inactive);
    }
}
