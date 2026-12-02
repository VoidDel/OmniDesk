//! LEDBAT++-inspired congestion-yielding ScavengerPacer coupled with real-time VideoQoS telemetry.

use serde::{Deserialize, Serialize};

/// Sub-frame queuing delay target (8.0 ms < half a 60 FPS frame) before bulk transfers yield.
pub const SCAVENGER_TARGET_QUEUE_MS: f64 = 8.0;

/// Guaranteed minimum floor (512 kbps = 64 KB/s) so background transfers never stall or time out.
pub const MIN_BULK_FLOOR_KBPS: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", content = "kbps", rename_all = "snake_case")]
pub enum PacerMode {
    /// Automatically yields bandwidth whenever screen bitrate rises or queuing delay approaches 8 ms.
    #[default]
    AutoScavenger,
    /// User-specified hard ceiling in kilobits per second.
    FixedCapKbps(u64),
    /// Unthrottled maximum throughput (used for standalone file-transfer-only sessions).
    Unlimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacerTelemetryInput {
    pub estimated_link_kbps: u64,
    pub video_target_kbps: u64,
    pub rt_queuing_delay_ms: f64,
    pub bulk_queuing_delay_ms: f64,
    pub screen_in_motion: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PacerSnapshot {
    pub mode: PacerMode,
    pub allowed_bulk_kbps: u64,
    pub yielding_to_screen: bool,
    pub observed_queue_ms: f64,
}

pub struct ScavengerPacer {
    mode: PacerMode,
    current_rate_kbps: f64,
    max_ceiling_kbps: u64,
    tokens_bytes: f64,
}

impl ScavengerPacer {
    pub fn new(mode: PacerMode, initial_kbps: u64, max_ceiling_kbps: u64) -> Self {
        let floor = MIN_BULK_FLOOR_KBPS as f64;
        Self {
            mode,
            current_rate_kbps: (initial_kbps as f64).max(floor),
            max_ceiling_kbps: max_ceiling_kbps.max(MIN_BULK_FLOOR_KBPS),
            tokens_bytes: 65_536.0,
        }
    }

    pub fn set_mode(&mut self, mode: PacerMode) {
        self.mode = mode;
    }

    pub fn mode(&self) -> PacerMode {
        self.mode
    }

    /// Updates the allowed bulk sending rate in `< 30 ms` response to real-time screen & queue metrics.
    pub fn update(&mut self, input: PacerTelemetryInput) -> PacerSnapshot {
        let observed_q = input.rt_queuing_delay_ms.max(input.bulk_queuing_delay_ms);

        match self.mode {
            PacerMode::Unlimited => {
                self.current_rate_kbps = self.max_ceiling_kbps as f64;
                return PacerSnapshot {
                    mode: self.mode,
                    allowed_bulk_kbps: self.max_ceiling_kbps,
                    yielding_to_screen: false,
                    observed_queue_ms: observed_q,
                };
            }
            PacerMode::FixedCapKbps(cap) => {
                let clamped = cap.clamp(MIN_BULK_FLOOR_KBPS, self.max_ceiling_kbps);
                self.current_rate_kbps = clamped as f64;
                return PacerSnapshot {
                    mode: self.mode,
                    allowed_bulk_kbps: clamped,
                    yielding_to_screen: false,
                    observed_queue_ms: observed_q,
                };
            }
            PacerMode::AutoScavenger => {}
        }

        // Compute dynamic headroom left after reserving 1.35x active video + 1.5 Mbps control margin.
        let video_reserve = if input.screen_in_motion {
            ((input.video_target_kbps as f64) * 1.35) as u64 + 1_500
        } else {
            input.video_target_kbps.saturating_add(500)
        };
        let headroom_kbps = input
            .estimated_link_kbps
            .saturating_sub(video_reserve)
            .clamp(MIN_BULK_FLOOR_KBPS, self.max_ceiling_kbps) as f64;

        let mut yielding = false;

        if observed_q > SCAVENGER_TARGET_QUEUE_MS {
            // Immediate LEDBAT++ multiplicative backoff when queuing delay exceeds 8 ms budget.
            let severity = ((observed_q - SCAVENGER_TARGET_QUEUE_MS) / SCAVENGER_TARGET_QUEUE_MS)
                .clamp(0.15, 0.70);
            self.current_rate_kbps *= 1.0 - severity;
            yielding = true;
        } else {
            // Gentle additive probe while queue remains well under 8 ms.
            let slack = (SCAVENGER_TARGET_QUEUE_MS - observed_q) / SCAVENGER_TARGET_QUEUE_MS;
            let additive_step = (self.max_ceiling_kbps as f64 * 0.08 * slack).max(512.0);
            self.current_rate_kbps += additive_step;
        }

        if input.screen_in_motion && self.current_rate_kbps > headroom_kbps {
            self.current_rate_kbps = headroom_kbps;
            yielding = true;
        }

        self.current_rate_kbps = self.current_rate_kbps.clamp(
            MIN_BULK_FLOOR_KBPS as f64,
            headroom_kbps.max(MIN_BULK_FLOOR_KBPS as f64),
        );

        PacerSnapshot {
            mode: self.mode,
            allowed_bulk_kbps: self.current_rate_kbps.round() as u64,
            yielding_to_screen: yielding,
            observed_queue_ms: observed_q,
        }
    }

    /// Refills token bucket over `elapsed_ms` and returns how many bytes may be transmitted now.
    pub fn claim_send_budget(&mut self, elapsed_ms: f64, desired_bytes: usize) -> usize {
        let bytes_per_ms = (self.current_rate_kbps * 1000.0 / 8.0) / 1000.0;
        let max_burst = (bytes_per_ms * 50.0).max(16_384.0);
        self.tokens_bytes = (self.tokens_bytes + bytes_per_ms * elapsed_ms.max(0.0)).min(max_burst);
        let grant = self.tokens_bytes.floor().max(0.0) as usize;
        let used = grant.min(desired_bytes);
        self.tokens_bytes -= used as f64;
        used
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scavenger_ramps_up_when_idle_and_yields_immediately_on_screen_spike_or_queue() {
        let mut pacer = ScavengerPacer::new(PacerMode::AutoScavenger, 4_000, 100_000);

        // 1. Static desktop, 2 ms queue on a 50 Mbps link -> bulk transfer ramps up smoothly.
        let mut snap = pacer.update(PacerTelemetryInput {
            estimated_link_kbps: 50_000,
            video_target_kbps: 800,
            rt_queuing_delay_ms: 2.0,
            bulk_queuing_delay_ms: 2.5,
            screen_in_motion: false,
        });
        for _ in 0..8 {
            snap = pacer.update(PacerTelemetryInput {
                estimated_link_kbps: 50_000,
                video_target_kbps: 800,
                rt_queuing_delay_ms: 2.0,
                bulk_queuing_delay_ms: 2.5,
                screen_in_motion: false,
            });
        }
        assert!(snap.allowed_bulk_kbps > 35_000);
        assert!(!snap.yielding_to_screen);

        // 2. Sudden fullscreen motion (24 Mbps video) + 14 ms queuing spike -> yields in 1 tick!
        let yielded = pacer.update(PacerTelemetryInput {
            estimated_link_kbps: 50_000,
            video_target_kbps: 24_000,
            rt_queuing_delay_ms: 14.0,
            bulk_queuing_delay_ms: 14.0,
            screen_in_motion: true,
        });
        assert!(yielded.yielding_to_screen);
        assert!(yielded.allowed_bulk_kbps <= 16_100);
        assert!(yielded.allowed_bulk_kbps >= MIN_BULK_FLOOR_KBPS);

        // 3. Severe congestion never drops below 64 KB/s (512 kbps) floor.
        for _ in 0..20 {
            let floor_snap = pacer.update(PacerTelemetryInput {
                estimated_link_kbps: 2_000,
                video_target_kbps: 2_000,
                rt_queuing_delay_ms: 40.0,
                bulk_queuing_delay_ms: 40.0,
                screen_in_motion: true,
            });
            assert_eq!(floor_snap.allowed_bulk_kbps, MIN_BULK_FLOOR_KBPS);
        }
    }
}
