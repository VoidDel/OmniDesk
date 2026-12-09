//! User preferences and appearance settings persisted as TOML.

use omnidesk_proto::ConnectionMode;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceSettings {
    pub mode: String,
    pub light_theme: String,
    pub dark_theme: String,
    pub accent: String,
    pub density: String,
    pub material: bool,
    pub material_kind: String,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            mode: "system".to_owned(),
            light_theme: "aurora".to_owned(),
            dark_theme: "midnight".to_owned(),
            accent: "theme".to_owned(),
            density: "comfortable".to_owned(),
            material: true,
            material_kind: "mica".to_owned(),
        }
    }
}

fn default_console_url() -> String {
    "https://omnidesk.omnikoi.com".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSettings {
    pub connection_mode: ConnectionMode,
    #[serde(default = "default_console_url")]
    pub console_url: String,
    pub bootstrap_servers: Vec<String>,
    pub enable_ipv6: bool,
    pub enable_upnp: bool,
    pub peer_relay_assist: bool,
    pub max_peer_relay_mbps: u32,
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            connection_mode: ConnectionMode::Auto,
            console_url: default_console_url(),
            bootstrap_servers: Vec::new(),
            enable_ipv6: true,
            enable_upnp: true,
            peer_relay_assist: false,
            max_peer_relay_mbps: 4,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_access_code_mode() -> String {
    "temp_only".to_owned()
}

fn default_temp_code_rotation() -> String {
    "after_session".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecuritySettings {
    /// Master switch: whether this client allows incoming remote control at all (if false, even same account is rejected).
    #[serde(default = "default_true")]
    pub allow_incoming_control: bool,
    /// Whether devices logged into the same Console account can connect directly without entering a verification code.
    #[serde(default = "default_true")]
    pub allow_same_account_direct: bool,
    pub unattended_enabled: bool,
    pub auto_lock_on_disconnect: bool,
    pub privacy_mode_preferred: bool,
    pub require_2fa: bool,
    #[serde(default = "default_true")]
    pub allow_remote_input: bool,
    #[serde(default = "default_true")]
    pub allow_clipboard_sync: bool,
    #[serde(default = "default_true")]
    pub allow_file_transfer: bool,
    /// Verification code mode: `"temp_only"`, `"temp_and_fixed"`, or `"fixed_only"`.
    #[serde(default = "default_access_code_mode")]
    pub access_code_mode: String,
    /// Temporary code auto-rotation policy: `"after_session"`, `"hourly"`, `"daily"`, or `"manual"`.
    #[serde(default = "default_temp_code_rotation")]
    pub temp_code_rotation: String,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            allow_incoming_control: true,
            allow_same_account_direct: true,
            unattended_enabled: true,
            auto_lock_on_disconnect: false,
            privacy_mode_preferred: false,
            require_2fa: false,
            allow_remote_input: true,
            allow_clipboard_sync: true,
            allow_file_transfer: true,
            access_code_mode: default_access_code_mode(),
            temp_code_rotation: default_temp_code_rotation(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub schema_version: u32,
    pub language: String,
    pub close_to_tray: bool,
    pub appearance: AppearanceSettings,
    pub network: NetworkSettings,
    pub security: SecuritySettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            language: "auto".to_owned(),
            close_to_tray: true,
            appearance: AppearanceSettings::default(),
            network: NetworkSettings::default(),
            security: SecuritySettings::default(),
        }
    }
}
