//! 4-Dimensional Server Node Scheduler (RTT/Jitter, Packet Loss, Bandwidth, User Load)
//! with 18% anti-flap hysteresis and Home + Backup dual-node selection.

use omnidesk_proto::{NodeLifecycle, SignalNodeInfo};
use std::collections::HashMap;

/// Client-observed probe metrics for a candidate server node.
#[derive(Debug, Clone, Copy)]
pub struct ClientProbeSample {
    pub rtt_ewma_ms: f64,
    pub jitter_ewma_ms: f64,
    pub loss_ratio: f64,
    pub estimated_downlink_mbps: f64,
}

impl Default for ClientProbeSample {
    fn default() -> Self {
        Self {
            rtt_ewma_ms: 50.0,
            jitter_ewma_ms: 2.0,
            loss_ratio: 0.0,
            estimated_downlink_mbps: 100.0,
        }
    }
}

/// Computes normalized 4D node cost (lower is healthier). Returns `f64::INFINITY` if circuit-broken.
pub fn evaluate_node_cost(node: &SignalNodeInfo, probe: &ClientProbeSample) -> f64 {
    if node.status != NodeLifecycle::Online {
        return f64::INFINITY;
    }
    let combined_loss = probe
        .loss_ratio
        .max(f64::from(node.telemetry.server_egress_loss));
    if combined_loss > 0.15 {
        return f64::INFINITY;
    }

    let max_users = node.telemetry.max_users.max(1);
    let load_ratio = f64::from(node.telemetry.active_users) / f64::from(max_users);
    if load_ratio > 0.98 {
        return f64::INFINITY;
    }

    // 1. Effective Latency term (RTT + 2.5 * Jitter, normalized to 200ms)
    let eff_latency = probe.rtt_ewma_ms + 2.5 * probe.jitter_ewma_ms;
    let l_hat = (eff_latency / 200.0).min(1.5);

    // 2. Non-linear Loss penalty (exponential above 2%)
    let excess_loss = (combined_loss - 0.02).max(0.0);
    let p_hat = (combined_loss / 0.02 + (excess_loss / 0.03).powi(2)).min(2.5);

    // 3. Available Bandwidth penalty
    let cap_bps = node.telemetry.max_bandwidth_bps.max(100_000_000) as f64;
    let free_bps = (node
        .telemetry
        .max_bandwidth_bps
        .saturating_sub(node.telemetry.used_bandwidth_bps)) as f64;
    let free_ratio = (free_bps / cap_bps).clamp(0.0, 1.0);
    let client_bw_factor = (20.0 / probe.estimated_downlink_mbps.max(1.0)).min(1.0);
    let b_hat = (1.0 - free_ratio) * 0.7 + client_bw_factor * 0.3;

    // 4. User Load penalty (steep above 80% capacity)
    let u_hat = if load_ratio <= 0.80 {
        load_ratio
    } else {
        0.80 + 40.0 * (load_ratio - 0.80).powi(2)
    };

    let weighted = 0.35 * l_hat + 0.35 * p_hat + 0.15 * b_hat + 0.15 * u_hat;
    let weight_scale = 100.0 / f64::from(node.weight.max(1));
    weighted * weight_scale
}

/// Estimates link capacity (Mbps) from back-to-back Packet-Train arrival dispersion.
pub fn estimate_packet_pair_mbps(packet_bytes: usize, dispersion_us: u64) -> f64 {
    if dispersion_us == 0 {
        return 1000.0;
    }
    let bits = (packet_bytes as f64) * 8.0;
    (bits / (dispersion_us as f64)).clamp(0.5, 10_000.0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSelection {
    pub home_node_id: String,
    pub backup_node_id: Option<String>,
    pub switched: bool,
}

/// Stateful node scheduler enforcing 18% anti-flap hysteresis (`0.82x` cost threshold across 2 rounds).
#[derive(Debug, Clone, Default)]
pub struct NodeScheduler {
    current_home: Option<String>,
    pending_better: Option<(String, u8)>,
}

impl NodeScheduler {
    pub fn select(
        &mut self,
        nodes: &[SignalNodeInfo],
        probes: &HashMap<String, ClientProbeSample>,
    ) -> Option<NodeSelection> {
        let mut scored: Vec<(&SignalNodeInfo, f64)> = nodes
            .iter()
            .map(|n| {
                let sample = probes.get(&n.node_id).copied().unwrap_or_default();
                (n, evaluate_node_cost(n, &sample))
            })
            .filter(|(_, c)| c.is_finite())
            .collect();

        scored.sort_by(|a, b| a.1.total_cmp(&b.1));
        let (best_node, best_cost) = *scored.first()?;

        let mut switched = false;
        let chosen_home = match self.current_home.clone() {
            None => {
                self.current_home = Some(best_node.node_id.clone());
                self.pending_better = None;
                best_node.node_id.clone()
            }
            Some(cur_id) => {
                let cur_cost = scored
                    .iter()
                    .find(|(n, _)| n.node_id == cur_id)
                    .map(|(_, c)| *c)
                    .unwrap_or(f64::INFINITY);

                if !cur_cost.is_finite() {
                    // Immediate failover when current node drains, times out, or trips circuit breaker!
                    switched = cur_id != best_node.node_id;
                    self.current_home = Some(best_node.node_id.clone());
                    self.pending_better = None;
                    best_node.node_id.clone()
                } else if best_node.node_id != cur_id && best_cost < cur_cost * 0.82 {
                    let count = match &self.pending_better {
                        Some((cand, c)) if cand == &best_node.node_id => c + 1,
                        _ => 1,
                    };
                    if count >= 2 {
                        self.current_home = Some(best_node.node_id.clone());
                        self.pending_better = None;
                        switched = true;
                        best_node.node_id.clone()
                    } else {
                        self.pending_better = Some((best_node.node_id.clone(), count));
                        cur_id
                    }
                } else {
                    self.pending_better = None;
                    cur_id
                }
            }
        };

        let home_region = nodes
            .iter()
            .find(|n| n.node_id == chosen_home)
            .map(|n| n.region_id.as_str())
            .unwrap_or("");

        // Prefer backup node in a distinct region first, otherwise second lowest cost overall.
        let backup = scored
            .iter()
            .find(|(n, _)| n.node_id != chosen_home && n.region_id != home_region)
            .or_else(|| scored.iter().find(|(n, _)| n.node_id != chosen_home))
            .map(|(n, _)| n.node_id.clone());

        Some(NodeSelection {
            home_node_id: chosen_home,
            backup_node_id: backup,
            switched,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use omnidesk_proto::NodeTelemetry;

    fn mk_node(id: &str, region: &str, active: u32, max: u32) -> SignalNodeInfo {
        SignalNodeInfo {
            node_id: id.into(),
            region_id: region.into(),
            host_domain: format!("{id}.example"),
            ipv4_addrs: vec![],
            ipv6_addrs: vec![],
            stun_alt_port: 36581,
            ws_port: 36583,
            node_pubkey: [0u8; 32],
            status: NodeLifecycle::Online,
            weight: 100,
            telemetry: NodeTelemetry {
                active_users: active,
                max_users: max,
                used_bandwidth_bps: 100_000_000,
                max_bandwidth_bps: 1_000_000_000,
                cpu_usage_ratio: 0.2,
                server_egress_loss: 0.0,
            },
        }
    }

    #[test]
    fn hysteresis_prevents_single_spike_flap_and_switches_on_sustained_gain_or_drain() {
        let mut sched = NodeScheduler::default();
        let n1 = mk_node("sig-sh", "cn-east", 200, 1000);
        let n2 = mk_node("sig-gz", "cn-south", 200, 1000);
        let mut probes = HashMap::new();
        probes.insert(
            "sig-sh".into(),
            ClientProbeSample {
                rtt_ewma_ms: 20.0,
                jitter_ewma_ms: 1.0,
                loss_ratio: 0.0,
                estimated_downlink_mbps: 200.0,
            },
        );
        probes.insert(
            "sig-gz".into(),
            ClientProbeSample {
                rtt_ewma_ms: 45.0,
                jitter_ewma_ms: 2.0,
                loss_ratio: 0.0,
                estimated_downlink_mbps: 200.0,
            },
        );

        let sel0 = sched.select(&[n1.clone(), n2.clone()], &probes).unwrap();
        assert_eq!(sel0.home_node_id, "sig-sh");
        assert_eq!(sel0.backup_node_id.as_deref(), Some("sig-gz"));

        // Make sig-gz dramatically better (sig-sh suffers 5% packet loss)
        probes.get_mut("sig-sh").unwrap().loss_ratio = 0.05;
        let sel1 = sched.select(&[n1.clone(), n2.clone()], &probes).unwrap();
        // Round 1 of hysteresis: still holds sig-sh
        assert!(!sel1.switched);
        assert_eq!(sel1.home_node_id, "sig-sh");

        // Round 2 sustained: switches cleanly to sig-gz!
        let sel2 = sched.select(&[n1, n2], &probes).unwrap();
        assert!(sel2.switched);
        assert_eq!(sel2.home_node_id, "sig-gz");
    }
}
