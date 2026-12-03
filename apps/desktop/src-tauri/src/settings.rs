//! User preferences and appearance settings persisted as TOML on disk.

use omnidesk_proto::ConnectionMode;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSettings {
    pub connection_mode: ConnectionMode,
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
            bootstrap_servers: vec!["127.0.0.1:36580".to_owned()],
            enable_ipv6: true,
            enable_upnp: true,
            peer_relay_assist: false,
            max_peer_relay_mbps: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecuritySettings {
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
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            unattended_enabled: true,
            auto_lock_on_disconnect: false,
            privacy_mode_preferred: false,
            require_2fa: false,
            allow_remote_input: true,
            allow_clipboard_sync: true,
            allow_file_transfer: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl Settings {
    pub fn load_from_disk(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        toml::from_str::<Self>(&raw).unwrap_or_default()
    }

    pub fn save_to_disk(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, body).map_err(|e| e.to_string())?;
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_persist_and_reload_toml_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("settings.toml");
        let mut s = Settings {
            language: "zh-CN".to_owned(),
            ..Settings::default()
        };
        s.security.allow_remote_input = false;
        s.security.allow_file_transfer = false;
        s.save_to_disk(&file).expect("save toml");

        let loaded = Settings::load_from_disk(&file);
        assert_eq!(loaded, s);
    }
}
