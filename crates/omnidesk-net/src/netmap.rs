//! Dynamic Ed25519-signed `NetMap` synchronization, disk cache, and DNS TXT bootstrap parser.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use omnidesk_crypto::verify_netmap;
use omnidesk_proto::{NodeLifecycle, SignalNodeInfo, SignedNetMap};
use parking_lot::RwLock;
use std::path::Path;
use std::time::Duration;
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

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_bytes(raw: &str) -> Option<Vec<u8>> {
    let s = raw.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    for chunk in pairs {
        let hex_pair = std::str::from_utf8(chunk).ok()?;
        let val = u8::from_str_radix(hex_pair, 16).ok()?;
        out.push(val);
    }
    Some(out)
}

fn dns_bootstrap_canonical_payload(revision: u64, endpoint_url: &str) -> String {
    format!("v=omnidesk1;rev={revision};url={endpoint_url}")
}

/// Signs a DNS TXT bootstrap hint (`v=omnidesk1;rev=...;url=...`) with the cluster root key.
pub fn sign_dns_bootstrap_hint(root_sk: &SigningKey, revision: u64, endpoint_url: &str) -> String {
    let msg = dns_bootstrap_canonical_payload(revision, endpoint_url);
    let sig = root_sk.sign(msg.as_bytes());
    encode_hex_lower(&sig.to_bytes())
}

/// Verifies a parsed DNS TXT bootstrap record using the hardcoded offline root Ed25519 public key.
pub fn verify_dns_bootstrap_hint(
    root_vk: &VerifyingKey,
    hint: &DnsBootstrapHint,
) -> Result<(), NetMapError> {
    let sig_bytes = decode_hex_bytes(&hint.signature_hex).ok_or(NetMapError::VerificationFailed)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| NetMapError::VerificationFailed)?;
    let msg = dns_bootstrap_canonical_payload(hint.revision, &hint.endpoint_url);
    root_vk
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| NetMapError::VerificationFailed)
}

/// Queries `_omnidesk-bootstrap.<domain>` DNS TXT over HTTPS (`application/dns-json`)
/// and verifies the Ed25519 signature against the offline root public key.
pub async fn query_dns_bootstrap_txt(
    domain: &str,
    root_vk: &VerifyingKey,
) -> Result<DnsBootstrapHint, NetMapError> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() {
        return Err(NetMapError::BadBootstrapRecord);
    }
    let url =
        format!("https://cloudflare-dns.com/dns-query?name=_omnidesk-bootstrap.{clean}&type=TXT");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| NetMapError::Io(e.to_string()))?;
    let resp = client
        .get(url)
        .header("Accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| NetMapError::Io(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(NetMapError::Io(format!("DoH HTTP {}", resp.status())));
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| NetMapError::Io(e.to_string()))?;
    let answers = json
        .get("Answer")
        .and_then(|v| v.as_array())
        .ok_or(NetMapError::BadBootstrapRecord)?;
    for item in answers {
        let Some(data) = item.get("data").and_then(|v| v.as_str()) else {
            continue;
        };
        let unquoted = data.trim().trim_matches('"').replace("\" \"", "");
        if let Ok(hint) = parse_dns_bootstrap_txt(&unquoted)
            && verify_dns_bootstrap_hint(root_vk, &hint).is_ok()
        {
            return Ok(hint);
        }
    }
    Err(NetMapError::VerificationFailed)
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

    pub fn current(&self) -> Option<SignedNetMap> {
        self.current.read().clone()
    }

    /// Applies an incoming `SignedNetMap` push or poll response if valid and newer.
    /// Returns `true` if the topology updated.
    ///
    /// Anti-rollback accepts a map whose revision is not lower than the current one, or whose
    /// signed `issued_at_unix` is strictly newer. Revisions only order maps of one stream: the
    /// Console account map counts `global + per-user` while the public map counts `global`, a
    /// signal node restarts at 1, and another account has its own per-user count. Comparing them
    /// across streams rejected every fresh public map after an account map was cached. A replayed
    /// old map still fails, because its signed issue time is older.
    pub fn apply_update(&self, incoming: SignedNetMap, now_unix: i64) -> Result<bool, NetMapError> {
        let (cur_rev, cur_issued) = self.current.read().as_ref().map_or((0, i64::MIN), |m| {
            (m.payload.revision, m.payload.issued_at_unix)
        });
        let min_revision = if incoming.payload.issued_at_unix > cur_issued {
            0
        } else {
            cur_rev
        };
        verify_netmap(&self.root_vk, &incoming, min_revision, now_unix)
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

    /// An account map (`global + per-user` revision) is cached, then the host falls back to the
    /// public map (`global` revision only). The fresher public map must be accepted; a replay of an
    /// older public map must still be rejected.
    #[test]
    fn netmap_store_accepts_fresher_map_from_lower_revision_stream() {
        let (root_sk, root_vk) = generate_identity_keypair();
        let store = NetMapStore::new(root_vk);
        let signed = |revision, issued_at_unix| {
            sign_netmap(
                &root_sk,
                NetMapPayload {
                    revision,
                    issued_at_unix,
                    expires_at_unix: 10_000,
                    signal_nodes: vec![],
                },
            )
            .unwrap()
        };
        let stale_public = signed(11, 90);
        assert!(store.apply_update(signed(15, 100), 200).unwrap());
        assert!(store.apply_update(stale_public, 200).is_err());
        assert!(store.apply_update(signed(11, 120), 200).unwrap());
        assert_eq!(store.revision(), 11);
        // Lower revision and older issue time is a genuine rollback.
        assert!(store.apply_update(signed(10, 110), 200).is_err());
        assert!(store.apply_update(signed(15, 130), 200).unwrap());
    }

    #[test]
    fn parses_dns_txt_bootstrap_record() {
        let (root_sk, root_vk) = generate_identity_keypair();
        let sig_hex = sign_dns_bootstrap_hint(&root_sk, 9, "https://ctrl.omnidesk.org");
        let txt = format!("v=omnidesk1;rev=9;url=https://ctrl.omnidesk.org;sig={sig_hex}");
        let parsed = parse_dns_bootstrap_txt(&txt).unwrap();
        assert_eq!(parsed.revision, 9);
        assert_eq!(parsed.endpoint_url, "https://ctrl.omnidesk.org");
        verify_dns_bootstrap_hint(&root_vk, &parsed).expect("valid root signature");

        let mut tampered = parsed;
        tampered.endpoint_url = "https://evil.example".into();
        assert!(verify_dns_bootstrap_hint(&root_vk, &tampered).is_err());
    }
}
