//! What a connected controller may do on this host, checked against the live settings.

use omnidesk_net::{FeatureAccess, HOST_DENIED, HostFeatures, LanTarget};
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// What the person at the host ticked for one session. It only narrows the settings.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionConsent {
    pub input: bool,
    pub clipboard: bool,
    pub files: bool,
    pub terminal: bool,
    pub tunnel: bool,
}

/// How a controller got in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionAccess {
    pub same_account: bool,
    /// `None` when nobody had to confirm the session.
    pub consent: Option<SessionConsent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Feature {
    FileRead,
    FileWrite,
    Terminal,
    LocalTunnel,
    LanTunnel,
}

impl Feature {
    pub fn denied(self) -> String {
        let (code, text) = match self {
            Self::FileRead => (
                "file_read",
                "browsing and downloading files is turned off on that computer",
            ),
            Self::FileWrite => (
                "file_write",
                "receiving files is turned off on that computer",
            ),
            Self::Terminal => (
                "terminal",
                "remote terminals are not allowed for this device on that computer",
            ),
            Self::LocalTunnel => (
                "local_tunnel",
                "forwarding to that computer's own ports is not allowed for this device",
            ),
            Self::LanTunnel => (
                "lan_tunnel",
                "forwarding to other computers through that computer is not allowed for this device",
            ),
        };
        format!("{HOST_DENIED}{code}: {text}")
    }
}

impl SessionAccess {
    fn consented(self, choice: impl FnOnce(SessionConsent) -> bool) -> bool {
        self.consent.is_none_or(choice)
    }

    pub fn may_control(self, allowed: bool) -> bool {
        allowed && self.consented(|c| c.input)
    }

    pub fn may_use_clipboard(self, allowed: bool) -> bool {
        allowed && self.consented(|c| c.clipboard)
    }

    pub fn may(self, features: &HostFeatures, feature: Feature) -> bool {
        let access = |access: FeatureAccess| access.includes(self.same_account);
        match feature {
            Feature::FileRead => features.allow_file_read && self.consented(|c| c.files),
            Feature::FileWrite => features.allow_file_write && self.consented(|c| c.files),
            Feature::Terminal => access(features.terminal_access) && self.consented(|c| c.terminal),
            Feature::LocalTunnel => {
                access(features.local_tunnel_access) && self.consented(|c| c.tunnel)
            }
            Feature::LanTunnel => {
                access(features.lan_tunnel_access) && self.consented(|c| c.tunnel)
            }
        }
    }

    /// Whether connections to `address`, reached under the name `host`, may be forwarded.
    pub fn may_reach(
        self,
        features: &HostFeatures,
        host: &str,
        address: SocketAddr,
    ) -> Result<(), String> {
        let feature = if is_this_computer(address.ip()) {
            Feature::LocalTunnel
        } else {
            Feature::LanTunnel
        };
        if !self.may(features, feature) {
            return Err(feature.denied());
        }
        let listed = || {
            features
                .lan_tunnel_targets
                .iter()
                .filter_map(|target| target.parse::<LanTarget>().ok())
                .any(|target| target.allows(host, address.ip(), address.port()))
        };
        if feature == Feature::LanTunnel && !listed() {
            return Err(format!(
                "{HOST_DENIED}lan_target: {host}:{} is not on that computer's list of allowed destinations",
                address.port()
            ));
        }
        Ok(())
    }

    /// The addresses of `host` that may be reached. Connecting to these instead of the name
    /// keeps a second lookup from leading somewhere else.
    pub async fn resolve(
        self,
        features: impl Fn() -> HostFeatures,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, String> {
        let addresses: Vec<SocketAddr> = if host.eq_ignore_ascii_case("localhost") {
            vec![
                SocketAddr::from(([127, 0, 0, 1], port)),
                SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
            ]
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else if self.may(&features(), Feature::LanTunnel) {
            tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("{host} cannot be found: {e}"))?
                .collect()
        } else {
            // Names are not looked up for a controller that may not use the answer.
            return Err(Feature::LanTunnel.denied());
        };
        let features = features();
        let mut denied = format!("{host} cannot be found");
        let reachable: Vec<SocketAddr> = addresses
            .into_iter()
            .filter(|address| match self.may_reach(&features, host, *address) {
                Ok(()) => true,
                Err(reason) => {
                    denied = reason;
                    false
                }
            })
            .collect();
        if reachable.is_empty() {
            return Err(denied);
        }
        Ok(reachable)
    }
}

/// Whether connecting to `ip` leads back to this computer, under whichever of its addresses.
fn is_this_computer(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || ip.is_unspecified() || UdpSocket::bind((ip, 0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN_DEVICE: SessionAccess = SessionAccess {
        same_account: true,
        consent: None,
    };
    const VISITOR: SessionAccess = SessionAccess {
        same_account: false,
        consent: None,
    };
    const ALL: [Feature; 5] = [
        Feature::FileRead,
        Feature::FileWrite,
        Feature::Terminal,
        Feature::LocalTunnel,
        Feature::LanTunnel,
    ];

    fn with(change: impl FnOnce(&mut HostFeatures)) -> HostFeatures {
        let mut features = HostFeatures::none();
        change(&mut features);
        features
    }

    #[test]
    fn each_setting_opens_only_its_own_feature() {
        let only = [
            with(|f| f.allow_file_read = true),
            with(|f| f.allow_file_write = true),
            with(|f| f.terminal_access = FeatureAccess::Everyone),
            with(|f| f.local_tunnel_access = FeatureAccess::Everyone),
            with(|f| f.lan_tunnel_access = FeatureAccess::Everyone),
        ];
        for (index, features) in only.iter().enumerate() {
            for (other, feature) in ALL.into_iter().enumerate() {
                assert_eq!(
                    VISITOR.may(features, feature),
                    index == other,
                    "{feature:?}"
                );
            }
        }
    }

    #[test]
    fn visitors_get_nothing_meant_for_the_own_devices() {
        let features = with(|f| {
            f.terminal_access = FeatureAccess::SameAccount;
            f.local_tunnel_access = FeatureAccess::SameAccount;
            f.lan_tunnel_access = FeatureAccess::SameAccount;
        });
        for feature in [Feature::Terminal, Feature::LocalTunnel, Feature::LanTunnel] {
            assert!(OWN_DEVICE.may(&features, feature));
            assert!(!VISITOR.may(&features, feature));
        }
    }

    #[test]
    fn consent_narrows_the_settings_but_never_widens_them() {
        let consent = |all| SessionAccess {
            same_account: false,
            consent: Some(SessionConsent {
                input: all,
                clipboard: all,
                files: all,
                terminal: all,
                tunnel: all,
            }),
        };
        let open = with(|f| {
            f.allow_file_read = true;
            f.allow_file_write = true;
            f.terminal_access = FeatureAccess::Everyone;
            f.local_tunnel_access = FeatureAccess::Everyone;
            f.lan_tunnel_access = FeatureAccess::Everyone;
        });
        for feature in ALL {
            assert!(consent(true).may(&open, feature));
            assert!(!consent(false).may(&open, feature));
            assert!(!consent(true).may(&HostFeatures::none(), feature));
        }
        assert!(!consent(false).may_control(true));
        assert!(!consent(true).may_control(false));
        assert!(!consent(false).may_use_clipboard(true));
    }

    #[tokio::test]
    async fn no_spelling_of_this_computer_passes_as_another_one() {
        let lan = with(|f| {
            f.lan_tunnel_access = FeatureAccess::Everyone;
            f.lan_tunnel_targets = vec!["*".to_owned()];
        });
        let mut spellings = vec![
            "localhost".to_owned(),
            "LOCALHOST".to_owned(),
            "127.0.0.1".to_owned(),
            "127.8.8.8".to_owned(),
            "::1".to_owned(),
            "::ffff:127.0.0.1".to_owned(),
            "0.0.0.0".to_owned(),
            "::".to_owned(),
        ];
        // The address this computer has in its own network, if it has one.
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0")
            && socket.connect("192.0.2.1:9").is_ok()
            && let Ok(own) = socket.local_addr()
        {
            spellings.push(own.ip().to_string());
        }
        for host in spellings {
            let refused = VISITOR.resolve(|| lan.clone(), &host, 3389).await;
            assert_eq!(refused, Err(Feature::LocalTunnel.denied()), "{host}");
        }
    }

    #[tokio::test]
    async fn other_computers_need_the_lan_setting_and_a_place_on_the_list() {
        let local = with(|f| f.local_tunnel_access = FeatureAccess::Everyone);
        assert!(
            VISITOR
                .resolve(|| local.clone(), "127.0.0.1", 22)
                .await
                .is_ok()
        );
        for host in ["192.0.2.7", "nas.invalid"] {
            let refused = VISITOR.resolve(|| local.clone(), host, 22).await;
            assert_eq!(refused, Err(Feature::LanTunnel.denied()), "{host}");
        }

        let mut lan = with(|f| f.lan_tunnel_access = FeatureAccess::Everyone);
        let refused = VISITOR.resolve(|| lan.clone(), "192.0.2.7", 22).await;
        assert!(refused.unwrap_err().starts_with("HOST_DENIED:lan_target: "));
        lan.lan_tunnel_targets = vec!["not a target".to_owned(), "192.0.2.0/24:22".to_owned()];
        assert!(
            VISITOR
                .resolve(|| lan.clone(), "192.0.2.7", 22)
                .await
                .is_ok()
        );
        assert!(
            VISITOR
                .resolve(|| lan.clone(), "192.0.2.7", 23)
                .await
                .is_err()
        );
    }
}
