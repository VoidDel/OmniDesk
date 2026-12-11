//! Which features beyond picture and input a host offers, and to whom.

use serde::{Deserialize, Serialize};

/// Start of the reason a host gives for refusing a feature, followed by the feature and
/// `: <English text>`. The text is for controllers that do not know the feature.
pub const HOST_DENIED: &str = "HOST_DENIED:";

/// Who may use a feature that reaches beyond the desktop picture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureAccess {
    #[default]
    Off,
    /// Devices signed in to the same account, not visitors with a code or the fixed password.
    SameAccount,
    Everyone,
}

impl FeatureAccess {
    pub fn includes(self, same_account: bool) -> bool {
        match self {
            Self::Off => false,
            Self::SameAccount => same_account,
            Self::Everyone => true,
        }
    }
}

/// The host's settings for files, terminals and port forwarding.
///
/// Reads the single `allowFileTransfer` of earlier versions as both file permissions, and keeps
/// writing it, so a host from before the split never falls back to allowing everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "HostFeaturesWire", into = "HostFeaturesWire")]
pub struct HostFeatures {
    /// Browse folders and download.
    pub allow_file_read: bool,
    /// Upload and paste files.
    pub allow_file_write: bool,
    pub terminal_access: FeatureAccess,
    /// Forward to ports of the host itself.
    pub local_tunnel_access: FeatureAccess,
    /// Forward to other computers the host can reach, limited to `lan_tunnel_targets`.
    pub lan_tunnel_access: FeatureAccess,
    /// See [`crate::lan_targets::LanTarget`] for the syntax. Empty allows no computer.
    pub lan_tunnel_targets: Vec<String>,
}

impl Default for HostFeatures {
    fn default() -> Self {
        Self {
            allow_file_read: true,
            allow_file_write: true,
            terminal_access: FeatureAccess::Off,
            local_tunnel_access: FeatureAccess::Off,
            lan_tunnel_access: FeatureAccess::Off,
            lan_tunnel_targets: Vec::new(),
        }
    }
}

impl HostFeatures {
    /// Nothing but picture and input.
    pub fn none() -> Self {
        Self {
            allow_file_read: false,
            allow_file_write: false,
            ..Self::default()
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostFeaturesWire {
    allow_file_transfer: Option<bool>,
    allow_file_read: Option<bool>,
    allow_file_write: Option<bool>,
    #[serde(default)]
    terminal_access: FeatureAccess,
    #[serde(default)]
    local_tunnel_access: FeatureAccess,
    #[serde(default)]
    lan_tunnel_access: FeatureAccess,
    #[serde(default)]
    lan_tunnel_targets: Vec<String>,
}

impl From<HostFeaturesWire> for HostFeatures {
    fn from(wire: HostFeaturesWire) -> Self {
        let files = wire.allow_file_transfer.unwrap_or(true);
        Self {
            allow_file_read: wire.allow_file_read.unwrap_or(files),
            allow_file_write: wire.allow_file_write.unwrap_or(files),
            terminal_access: wire.terminal_access,
            local_tunnel_access: wire.local_tunnel_access,
            lan_tunnel_access: wire.lan_tunnel_access,
            lan_tunnel_targets: wire.lan_tunnel_targets,
        }
    }
}

impl From<HostFeatures> for HostFeaturesWire {
    fn from(features: HostFeatures) -> Self {
        Self {
            allow_file_transfer: Some(features.allow_file_read && features.allow_file_write),
            allow_file_read: Some(features.allow_file_read),
            allow_file_write: Some(features.allow_file_write),
            terminal_access: features.terminal_access,
            local_tunnel_access: features.local_tunnel_access,
            lan_tunnel_access: features.lan_tunnel_access,
            lan_tunnel_targets: features.lan_tunnel_targets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_old_file_switch_sets_both_permissions_and_nothing_else_opens() {
        for allowed in [true, false] {
            let raw = format!(r#"{{"allowFileTransfer":{allowed}}}"#);
            let features: HostFeatures = serde_json::from_str(&raw).unwrap();
            assert_eq!(features.allow_file_read, allowed);
            assert_eq!(features.allow_file_write, allowed);
            assert_eq!(features.terminal_access, FeatureAccess::Off);
            assert_eq!(features.local_tunnel_access, FeatureAccess::Off);
            assert_eq!(features.lan_tunnel_access, FeatureAccess::Off);
        }
    }

    #[test]
    fn an_older_version_sees_files_off_unless_both_directions_are_allowed() {
        let features = HostFeatures {
            allow_file_write: false,
            terminal_access: FeatureAccess::SameAccount,
            ..HostFeatures::default()
        };
        let json = serde_json::to_value(&features).unwrap();
        assert_eq!(json["allowFileTransfer"], false);
        assert_eq!(json["terminalAccess"], "same_account");
        assert_eq!(
            serde_json::from_value::<HostFeatures>(json).unwrap(),
            features
        );
    }
}
