//! Structured connection, permission, file transfer, and privacy audit event ring.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    IncomingSessionRequested,
    SessionAccepted,
    SessionRejected,
    SessionEnded,
    PrivacyModeChanged,
    WakeOnLanSent,
    FileTransferCompleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: AuditKind,
    pub peer_id: String,
    pub summary: String,
}

pub struct AuditLogRing {
    capacity: usize,
    next_seq: Mutex<u64>,
    records: Mutex<VecDeque<AuditEvent>>,
}

impl AuditLogRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            next_seq: Mutex::new(1),
            records: Mutex::new(VecDeque::new()),
        }
    }

    /// Restores persisted audit events from a JSONL file, maintaining monotonic sequence numbers.
    pub fn load_jsonl(capacity: usize, jsonl_text: &str) -> Self {
        let cap = capacity.max(16);
        let mut records = VecDeque::with_capacity(cap);
        let mut max_seq = 0u64;
        for line in jsonl_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(evt) = serde_json::from_str::<AuditEvent>(trimmed) {
                max_seq = max_seq.max(evt.seq);
                if records.len() >= cap {
                    records.pop_front();
                }
                records.push_back(evt);
            }
        }
        Self {
            capacity: cap,
            next_seq: Mutex::new(max_seq + 1),
            records: Mutex::new(records),
        }
    }

    pub fn record(
        &self,
        timestamp_ms: u64,
        kind: AuditKind,
        peer_id: impl Into<String>,
        summary: impl Into<String>,
    ) -> AuditEvent {
        let mut seq_guard = self.next_seq.lock();
        let seq = *seq_guard;
        *seq_guard += 1;
        drop(seq_guard);

        let evt = AuditEvent {
            seq,
            timestamp_ms,
            kind,
            peer_id: peer_id.into(),
            summary: summary.into(),
        };
        let mut ring = self.records.lock();
        if ring.len() >= self.capacity {
            ring.pop_front();
        }
        ring.push_back(evt.clone());
        evt
    }

    pub fn list_recent(&self) -> Vec<AuditEvent> {
        let ring = self.records.lock();
        ring.iter().rev().cloned().collect()
    }

    pub fn export_jsonl(&self) -> String {
        let ring = self.records.lock();
        let mut out = String::new();
        for item in ring.iter() {
            if let Ok(line) = serde_json::to_string(item) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_ring_caps_capacity_and_exports_jsonl() {
        let ring = AuditLogRing::new(16);
        for i in 0..20 {
            ring.record(
                1000 + i,
                AuditKind::SessionAccepted,
                format!("peer-{i}"),
                "accepted control session",
            );
        }
        let recent = ring.list_recent();
        assert_eq!(recent.len(), 16);
        assert_eq!(recent[0].seq, 20);
        assert_eq!(recent.last().unwrap().seq, 5);
        assert_eq!(ring.export_jsonl().lines().count(), 16);
    }
}
