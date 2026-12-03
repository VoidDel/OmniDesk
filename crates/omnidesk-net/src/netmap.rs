//! Dynamic Ed25519-signed `NetMap` synchronization, disk cache, and DNS TXT bootstrap parser.

use ed25519_dalek::VerifyingKey;
use omnidesk_crypto::verify_netmap;
use omnidesk_proto::{NodeLifecycle, SignalNodeInfo, SignedNetMap};
use parking_lot::RwLock;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetMapError {
    #[error("signature verification or anti-rollback check failed")]
    VerificationFailed,
    #[error("malformed DNS bootstrap record")]
    BadBootstrapRecord,
    #[error("io error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBootstrapHint {
    pub revision: u64,
    pub endpoint_url: String,
    pub signature_hex: String,
}

/// Parses a DNS TXT bootstrap record formatted as `v=omnidesk1;rev=42;url=https://node.example;sig=deadbeef`.
pub fn parse_dns_bootstrap_txt(txt: &str) -> Result<DnsBootstrapHint, NetMapError> {
    let mut ver_ok = false;
    let mut rev = None;
    let mut url = None;
    let mut sig = None;

    for part in txt.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let k = kv.next().unwrap_or("");
        let v = kv.next().unwrap_or("");
        match k {
            "v" if v == "omnidesk1" => ver_ok = true,
            "rev" => rev = v.parse::<u64>().ok(),
            "url" if !v.is_empty() => url = Some(v.to_owned()),
            "sig" if !v.is_empty() => sig = Some(v.to_owned()),
            _ => {}
        }
    }

    if !ver_ok {
        return Err(NetMapError::BadBootstrapRecord);
    }
    Ok(DnsBootstrapHint {
        revision: rev.ok_or(NetMapError::BadBootstrapRecord)?,
        endpoint_url: url.ok_or(NetMapError::BadBootstrapRecord)?,
        signature_hex: sig.ok_or(NetMapError::BadBootstrapRecord)?,
    })
}

/// Thread-safe dynamic server topology store enforcing Ed25519 signature verification and anti-rollback.
pub struct NetMapStore {
    root_vk: VerifyingKey,
    current: RwLock<Option<SignedNetMap>>,
}

impl NetMapStore {
    pub fn new(root_vk: VerifyingKey) -> Self {
        Self {
            root_vk,
            current: RwLock::new(None),
        }
    }

    pub fn revision(&self) -> u64 {
        self.current
            .read()
            .as_ref()
            .map_or(0, |m| m.payload.revision)
    }

    /// Applies an incoming `SignedNetMap` push or poll response if valid and newer.
    /// Returns `true` if the topology updated.
    pub fn apply_update(&self, incoming: SignedNetMap, now_unix: i64) -> Result<bool, NetMapError> {
        let cur_rev = self.revision();
        verify_netmap(&self.root_vk, &incoming, cur_rev, now_unix)
            .map_err(|_| NetMapError::VerificationFailed)?;
        if incoming.payload.revision == cur_rev && self.current.read().is_some() {
            return Ok(false);
        }
        *self.current.write() = Some(incoming);
        Ok(true)
    }

    pub fn active_signal_nodes(&self) -> Vec<SignalNodeInfo> {
        self.current
            .read()
            .as_ref()
            .map(|m| {
                m.payload
                    .signal_nodes
                    .iter()
                    .filter(|n| n.status == NodeLifecycle::Online)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn is_node_draining(&self, node_id: &str) -> bool {
        self.current
            .read()
            .as_ref()
            .and_then(|m| m.payload.signal_nodes.iter().find(|n| n.node_id == node_id))
            .is_some_and(|n| n.status != NodeLifecycle::Online)
    }

    pub fn save_cache(&self, path: &Path) -> Result<(), NetMapError> {
        let guard = self.current.read();
        let Some(map) = guard.as_ref() else {
            return Ok(());
        };
        let bytes = bincode::serialize(map).map_err(|e| NetMapError::Io(e.to_string()))?;
        std::fs::write(path, bytes).map_err(|e| NetMapError::Io(e.to_string()))
    }

    pub fn load_cache(&self, path: &Path, now_unix: i64) -> Result<bool, NetMapError> {
        let bytes = std::fs::read(path).map_err(|e| NetMapError::Io(e.to_string()))?;
        let map: SignedNetMap =
            bincode::deserialize(&bytes).map_err(|e| NetMapError::Io(e.to_string()))?;
        self.apply_update(map, now_unix)
    }

    /// Fetches a `SignedNetMap` JSON document from an HTTP/HTTPS endpoint and verifies its Ed25519 signature.
    pub async fn fetch_and_apply_http(
        &self,
        endpoint_url: &str,
        now_unix: i64,
    ) -> Result<bool, NetMapError> {
        let resp = reqwest::get(endpoint_url)
            .await
            .map_err(|e| NetMapError::Io(e.to_string()))?;
        let incoming: SignedNetMap = resp
            .json()
            .await
            .map_err(|e| NetMapError::Io(e.to_string()))?;
        self.apply_update(incoming, now_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_crypto::{generate_identity_keypair, sign_netmap};
    use omnidesk_proto::{NetMapPayload, NodeTelemetry};

    #[test]
    fn netmap_store_verifies_signature_prevents_rollback_and_detects_drain() {
        let (root_sk, root_vk) = generate_identity_keypair();
        let store = NetMapStore::new(root_vk);

        let node = SignalNodeInfo {
            node_id: "sig-ap-01".into(),
            region_id: "ap-east".into(),
            host_domain: "sig1.example.org".into(),
            ipv4_addrs: vec!["127.0.0.1:36580".parse().unwrap()],
            ipv6_addrs: vec![],
            stun_alt_port: 36581,
            ws_port: 36583,
            node_pubkey: [1u8; 32],
            status: NodeLifecycle::Online,
            weight: 100,
            telemetry: NodeTelemetry::default(),
        };

        let m1 = sign_netmap(
            &root_sk,
            NetMapPayload {
                revision: 1,
                issued_at_unix: 100,
                expires_at_unix: 10_000,
                signal_nodes: vec![node.clone()],
            },
        )
        .unwrap();
        assert!(store.apply_update(m1.clone(), 200).unwrap());
        assert_eq!(store.active_signal_nodes().len(), 1);

        // Drain node in revision 2 without client update
        let mut drained = node;
        drained.status = NodeLifecycle::Draining;
        let m2 = sign_netmap(
            &root_sk,
            NetMapPayload {
                revision: 2,
                issued_at_unix: 110,
                expires_at_unix: 10_000,
                signal_nodes: vec![drained],
            },
        )
        .unwrap();
        assert!(store.apply_update(m2, 200).unwrap());
        assert!(store.is_node_draining("sig-ap-01"));
        assert!(store.active_signal_nodes().is_empty());

        // Rollback to rev 1 must fail!
        assert!(store.apply_update(m1, 200).is_err());
    }

    #[test]
    fn parses_dns_txt_bootstrap_record() {
        let parsed =
            parse_dns_bootstrap_txt("v=omnidesk1;rev=9;url=https://ctrl.omnidesk.org;sig=abcd")
                .unwrap();
        assert_eq!(parsed.revision, 9);
        assert_eq!(parsed.endpoint_url, "https://ctrl.omnidesk.org");
    }
}
