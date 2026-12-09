//! 4-Dimensional Server Node Scheduler (RTT/Jitter, Packet Loss, Bandwidth, User Load)
//! with 18% anti-flap hysteresis and Home + Backup dual-node selection.

use omnidesk_proto::{NodeLifecycle, SignalNodeInfo};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SchedulerRole {
    #[default]
    SignalNode,
    RelayNode,
}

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

/// Computes normalized 4D node cost (lower is healthier) using role-specific weights
/// (`SignalNode`: 0.40/0.35/0.05/0.20, `RelayNode`: 0.25/0.35/0.25/0.15).
pub fn evaluate_node_cost_for_role(
    node: &SignalNodeInfo,
    probe: &ClientProbeSample,
    role: SchedulerRole,
) -> f64 {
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

    let (w_l, w_p, w_b, w_u) = match role {
        SchedulerRole::SignalNode => (0.40, 0.35, 0.05, 0.20),
        SchedulerRole::RelayNode => (0.25, 0.35, 0.25, 0.15),
    };
    let weighted = w_l * l_hat + w_p * p_hat + w_b * b_hat + w_u * u_hat;
    let weight_scale = 100.0 / f64::from(node.weight.max(1));
    weighted * weight_scale
}

/// Computes normalized 4D node cost using default `SignalNode` weights. Returns `f64::INFINITY` if circuit-broken.
pub fn evaluate_node_cost(node: &SignalNodeInfo, probe: &ClientProbeSample) -> f64 {
    evaluate_node_cost_for_role(node, probe, SchedulerRole::SignalNode)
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

/// Co-optimizes a shared Relay node for both Client (`client_probes`) and Host (`host_probes`)
/// by minimizing `cost_relay(A->R) + cost_relay(B->R) + 0.35 * |RTT_A - RTT_B| / 200ms`.
pub fn select_pair_relay(
    nodes: &[SignalNodeInfo],
    client_probes: &HashMap<String, ClientProbeSample>,
    host_probes: &HashMap<String, ClientProbeSample>,
) -> Option<NodeSelection> {
    let mut scored: Vec<(&SignalNodeInfo, f64)> = nodes
        .iter()
        .filter_map(|n| {
            let ca = client_probes.get(&n.node_id).copied().unwrap_or_default();
            let cb = host_probes.get(&n.node_id).copied().unwrap_or_default();
            let cost_a = evaluate_node_cost_for_role(n, &ca, SchedulerRole::RelayNode);
            let cost_b = evaluate_node_cost_for_role(n, &cb, SchedulerRole::RelayNode);
            if !cost_a.is_finite() || !cost_b.is_finite() {
                return None;
            }
            let asymmetry = (ca.rtt_ewma_ms - cb.rtt_ewma_ms).abs() / 200.0;
            Some((n, cost_a + cost_b + 0.35 * asymmetry))
        })
        .collect();
    scored.sort_by(|a, b| a.1.total_cmp(&b.1));
    let (home, _) = *scored.first()?;
    let backup = scored
        .iter()
        .find(|(n, _)| n.node_id != home.node_id && n.region_id != home.region_id)
        .or_else(|| scored.iter().find(|(n, _)| n.node_id != home.node_id))
        .map(|(n, _)| n.node_id.clone());
    Some(NodeSelection {
        home_node_id: home.node_id.clone(),
        backup_node_id: backup,
        switched: false,
    })
}

/// Stateful node scheduler enforcing 18% anti-flap hysteresis (`0.82x` cost threshold across 2 rounds),
/// a 60s non-emergency switch cooldown, and immediate emergency failover on drain, 3 consecutive timeouts,
/// or sustained `>8%` packet loss (>= 4s).
#[derive(Debug, Clone)]
pub struct NodeScheduler {
    role: SchedulerRole,
    current_home: Option<String>,
    pending_better: Option<(String, u8)>,
    cooldown: Duration,
    last_switch_at: Option<Instant>,
    consecutive_timeouts: u8,
    high_loss_since: Option<Instant>,
}

impl Default for NodeScheduler {
    fn default() -> Self {
        Self::new(SchedulerRole::SignalNode)
    }
}

impl NodeScheduler {
    pub fn new(role: SchedulerRole) -> Self {
        Self {
            role,
            current_home: None,
            pending_better: None,
            cooldown: Duration::from_secs(60),
            last_switch_at: None,
            consecutive_timeouts: 0,
            high_loss_since: None,
        }
    }

    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    pub fn record_timeout(&mut self) {
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
    }

    pub fn record_healthy_rtt(&mut self) {
        self.consecutive_timeouts = 0;
    }

    pub fn select(
        &mut self,
        nodes: &[SignalNodeInfo],
        probes: &HashMap<String, ClientProbeSample>,
    ) -> Option<NodeSelection> {
        let mut scored: Vec<(&SignalNodeInfo, f64)> = nodes
            .iter()
            .map(|n| {
                let sample = probes.get(&n.node_id).copied().unwrap_or_default();
                (n, evaluate_node_cost_for_role(n, &sample, self.role))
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
                // Do not start switch cooldown on initial selection!
                best_node.node_id.clone()
            }
            Some(cur_id) => {
                let cur_cost = scored
                    .iter()
                    .find(|(n, _)| n.node_id == cur_id)
                    .map(|(_, c)| *c)
                    .unwrap_or(f64::INFINITY);

                let cur_loss = probes.get(&cur_id).map_or(0.0, |p| p.loss_ratio);
                if cur_loss > 0.08 {
                    if self.high_loss_since.is_none() {
                        self.high_loss_since = Some(Instant::now());
                    }
                } else {
                    self.high_loss_since = None;
                }
                let sustained_high_loss = self
                    .high_loss_since
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(4));
                let emergency =
                    !cur_cost.is_finite() || self.consecutive_timeouts >= 3 || sustained_high_loss;

                if emergency {
                    // Immediate failover when current node drains, hits 3 timeouts, or suffers sustained >8% loss!
                    switched = cur_id != best_node.node_id;
                    if switched {
                        self.last_switch_at = Some(Instant::now());
                    }
                    self.current_home = Some(best_node.node_id.clone());
                    self.pending_better = None;
                    self.consecutive_timeouts = 0;
                    self.high_loss_since = None;
                    best_node.node_id.clone()
                } else if best_node.node_id != cur_id && best_cost < cur_cost * 0.82 {
                    let count = match &self.pending_better {
                        Some((cand, c)) if cand == &best_node.node_id => c + 1,
                        _ => 1,
                    };
                    let cooldown_elapsed = self
                        .last_switch_at
                        .is_none_or(|t| t.elapsed() >= self.cooldown);
                    if count >= 2 && cooldown_elapsed {
                        self.current_home = Some(best_node.node_id.clone());
                        self.pending_better = None;
                        self.last_switch_at = Some(Instant::now());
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

    #[test]
    fn role_weights_cooldown_emergency_bypass_and_pair_relay_converge() {
        let low_rtt_congested = mk_node("sig-a", "cn-east", 200, 1000);
        let mut relay_rich = mk_node("sig-b", "cn-south", 200, 1000);
        relay_rich.telemetry.max_bandwidth_bps = 10_000_000_000;
        relay_rich.telemetry.used_bandwidth_bps = 100_000_000;

        let p = ClientProbeSample {
            rtt_ewma_ms: 40.0,
            jitter_ewma_ms: 2.0,
            loss_ratio: 0.0,
            estimated_downlink_mbps: 100.0,
        };
        let sig_cost =
            evaluate_node_cost_for_role(&low_rtt_congested, &p, SchedulerRole::SignalNode);
        let rel_cost =
            evaluate_node_cost_for_role(&low_rtt_congested, &p, SchedulerRole::RelayNode);
        assert_ne!(sig_cost, rel_cost);

        // 60s cooldown blocks non-emergency switch right after an earlier switch
        let mut sched = NodeScheduler::new(SchedulerRole::RelayNode);
        let mut probes = HashMap::new();
        probes.insert("sig-a".into(), p);
        probes.insert(
            "sig-b".into(),
            ClientProbeSample {
                rtt_ewma_ms: 55.0,
                ..p
            },
        );
        let _ = sched
            .select(&[low_rtt_congested.clone(), relay_rich.clone()], &probes)
            .unwrap();
        sched.last_switch_at = Some(Instant::now());
        probes.get_mut("sig-a").unwrap().loss_ratio = 0.05;
        let _ = sched
            .select(&[low_rtt_congested.clone(), relay_rich.clone()], &probes)
            .unwrap();
        let blocked = sched
            .select(&[low_rtt_congested.clone(), relay_rich.clone()], &probes)
            .unwrap();
        assert!(!blocked.switched, "cooldown must block non-emergency flap");

        // 3 timeouts trigger immediate emergency bypass regardless of cooldown!
        sched.record_timeout();
        sched.record_timeout();
        sched.record_timeout();
        let emerg = sched
            .select(&[low_rtt_congested.clone(), relay_rich.clone()], &probes)
            .unwrap();
        assert!(emerg.switched);
        assert_eq!(emerg.home_node_id, "sig-b");

        // Co-optimized pair selection converges on mutually balanced midpoint relay!
        let mut client_probes = HashMap::new();
        let mut host_probes = HashMap::new();
        client_probes.insert(
            "sig-a".into(),
            ClientProbeSample {
                rtt_ewma_ms: 15.0,
                ..p
            },
        );
        host_probes.insert(
            "sig-a".into(),
            ClientProbeSample {
                rtt_ewma_ms: 140.0,
                ..p
            },
        );
        client_probes.insert(
            "sig-b".into(),
            ClientProbeSample {
                rtt_ewma_ms: 35.0,
                ..p
            },
        );
        host_probes.insert(
            "sig-b".into(),
            ClientProbeSample {
                rtt_ewma_ms: 38.0,
                ..p
            },
        );
        let pair = select_pair_relay(
            &[low_rtt_congested, relay_rich],
            &client_probes,
            &host_probes,
        )
        .unwrap();
        assert_eq!(pair.home_node_id, "sig-b");
    }
}
