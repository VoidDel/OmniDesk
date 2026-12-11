//! Rate of bulk transfers that share a connection with the screen stream.

use std::time::{Duration, Instant};

/// Guaranteed minimum (512 kbps = 64 KB/s) so transfers never stall or time out.
pub const MIN_BULK_FLOOR_KBPS: u64 = 512;

/// Queueing a bulk transfer may add to the path. Above ordinary Wi-Fi jitter, so noise does not
/// throttle a transfer, and well below the delay at which the screen stream lowers its own bitrate.
pub const BULK_QUEUE_TARGET_MS: f64 = 25.0;

/// Loss in one interval that means a rate limiter or a full queue rather than a noisy radio link.
const BULK_LOSS_LIMIT: f64 = 0.05;

/// Packets needed in one interval before its loss ratio means anything.
const BULK_LOSS_MIN_PACKETS: u64 = 40;

const BULK_MIN_INTERVAL: Duration = Duration::from_millis(100);

/// How long the lowest RTT is trusted as the empty-queue RTT; between one and two of these.
const BULK_BASE_RTT_SPAN: Duration = Duration::from_secs(10);

/// After a path change the smoothed RTT still mixes both paths.
const BULK_PATH_SETTLE: Duration = Duration::from_secs(1);

/// State of the connection a bulk transfer shares, read from the transport.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BulkLinkSample {
    /// Smoothed round-trip time.
    pub rtt_ms: f64,
    /// Packets sent since the connection started.
    pub sent_packets: u64,
    /// Packets lost since the connection started.
    pub lost_packets: u64,
}

/// Chooses the sending rate of one bulk transfer from what the sender measures on its own
/// connection: it speeds up while the path is clear and gives way when the transfer itself builds
/// a queue or runs into a rate limiter.
///
/// It decides at most once per round trip. Deciding again before the effect of the last change is
/// visible would count one burst of delay many times and drive the rate to the floor.
#[derive(Debug)]
pub struct BulkRateGovernor {
    rate_kbps: f64,
    /// Rate at which the path last pushed back; above it the rate grows slowly.
    cautious_above_kbps: f64,
    decided_at: Option<Instant>,
    relayed: Option<bool>,
    settle_until: Option<Instant>,
    gave_way_at: Option<Instant>,
    base_rtt_ms: f64,
    prev_base_rtt_ms: f64,
    base_since: Option<Instant>,
    counted: Option<(u64, u64)>,
}

impl Default for BulkRateGovernor {
    fn default() -> Self {
        Self {
            rate_kbps: 0.0,
            cautious_above_kbps: f64::INFINITY,
            decided_at: None,
            relayed: None,
            settle_until: None,
            gave_way_at: None,
            base_rtt_ms: f64::INFINITY,
            prev_base_rtt_ms: f64::INFINITY,
            base_since: None,
            counted: None,
        }
    }
}

impl BulkRateGovernor {
    /// Rate for the next chunk, never above `ceiling_kbps`. Without a `sample` (a transport that
    /// reports nothing) the ceiling is all there is to go by.
    pub fn next_kbps(
        &mut self,
        now: Instant,
        ceiling_kbps: u64,
        relayed: bool,
        sample: Option<BulkLinkSample>,
    ) -> u64 {
        let ceiling = ceiling_kbps.max(MIN_BULK_FLOOR_KBPS) as f64;
        let Some(sample) = sample else {
            return ceiling as u64;
        };
        if self.relayed != Some(relayed) {
            // First chunk, or the session moved between relay and direct: measure afresh.
            let first = self.relayed.is_none();
            *self = Self {
                rate_kbps: ceiling / 4.0,
                relayed: Some(relayed),
                decided_at: Some(now),
                settle_until: (!first).then(|| now + BULK_PATH_SETTLE),
                counted: Some((sample.sent_packets, sample.lost_packets)),
                ..Self::default()
            };
        }
        if self.settle_until.is_some_and(|until| now < until) {
            self.counted = Some((sample.sent_packets, sample.lost_packets));
            return self.clamped(ceiling);
        }

        let queue_ms = self.queue_ms(now, sample.rtt_ms);
        let interval = BULK_MIN_INTERVAL.max(Duration::from_secs_f64(sample.rtt_ms / 1000.0));
        if self
            .decided_at
            .is_some_and(|at| now.saturating_duration_since(at) < interval)
        {
            return self.clamped(ceiling);
        }
        self.decided_at = Some(now);

        if self.loses_packets(sample) {
            // A relay drops everything above the rate it granted, the screen stream included. Stay
            // off the floor: a lossy but idle link still carries a useful transfer.
            self.gave_way_at = Some(now);
            self.cautious_above_kbps = self.rate_kbps * 0.9;
            self.rate_kbps = (self.rate_kbps * 0.7).max(ceiling / 8.0);
        } else if queue_ms > BULK_QUEUE_TARGET_MS {
            self.gave_way_at = Some(now);
            let excess = (queue_ms - BULK_QUEUE_TARGET_MS) / BULK_QUEUE_TARGET_MS;
            self.cautious_above_kbps = self.rate_kbps * 0.9;
            self.rate_kbps *= 1.0 - (excess * 0.5).clamp(0.1, 0.5);
        } else if self.rate_kbps < self.cautious_above_kbps {
            self.rate_kbps += ceiling * 0.10;
        } else {
            self.rate_kbps += ceiling * 0.01;
            self.cautious_above_kbps = self.rate_kbps;
        }
        self.clamped(ceiling)
    }

    /// When the rate was last lowered because the path pushed back.
    pub fn gave_way_at(&self) -> Option<Instant> {
        self.gave_way_at
    }

    fn clamped(&mut self, ceiling: f64) -> u64 {
        self.rate_kbps = self.rate_kbps.clamp(MIN_BULK_FLOOR_KBPS as f64, ceiling);
        self.rate_kbps.round() as u64
    }

    /// RTT above the lowest one seen lately. The minimum expires, so a route that became longer is
    /// not taken for a queue forever.
    fn queue_ms(&mut self, now: Instant, rtt_ms: f64) -> f64 {
        let since = *self.base_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= BULK_BASE_RTT_SPAN {
            self.prev_base_rtt_ms = self.base_rtt_ms;
            self.base_rtt_ms = f64::INFINITY;
            self.base_since = Some(now);
        }
        self.base_rtt_ms = self.base_rtt_ms.min(rtt_ms);
        rtt_ms - self.base_rtt_ms.min(self.prev_base_rtt_ms)
    }

    fn loses_packets(&mut self, sample: BulkLinkSample) -> bool {
        let (sent0, lost0) = self
            .counted
            .unwrap_or((sample.sent_packets, sample.lost_packets));
        let sent = sample.sent_packets.saturating_sub(sent0);
        let lost = sample.lost_packets.saturating_sub(lost0);
        if sent < BULK_LOSS_MIN_PACKETS {
            return false;
        }
        self.counted = Some((sample.sent_packets, sample.lost_packets));
        lost as f64 / sent as f64 > BULK_LOSS_LIMIT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A path with a fixed capacity and a queue. With `granted_kbps` it also drops everything above
    /// that rate, as a relay does.
    struct SimLink {
        capacity_kbps: f64,
        base_rtt_ms: f64,
        granted_kbps: Option<f64>,
        queue_kbit: f64,
        sent: f64,
        lost: f64,
    }

    impl SimLink {
        fn new(capacity_kbps: f64, base_rtt_ms: f64) -> Self {
            Self {
                capacity_kbps,
                base_rtt_ms,
                granted_kbps: None,
                queue_kbit: 0.0,
                sent: 0.0,
                lost: 0.0,
            }
        }

        fn step(&mut self, offered_kbps: f64, ms: f64) -> BulkLinkSample {
            let passed = self
                .granted_kbps
                .map_or(offered_kbps, |g| offered_kbps.min(g));
            let packets = offered_kbps * ms / 9_600.0;
            self.sent += packets;
            self.lost += packets * (1.0 - passed / offered_kbps);
            self.queue_kbit =
                (self.queue_kbit + (passed - self.capacity_kbps) * ms / 1000.0).max(0.0);
            BulkLinkSample {
                rtt_ms: self.base_rtt_ms + self.queue_kbit / self.capacity_kbps * 1000.0,
                sent_packets: self.sent as u64,
                lost_packets: self.lost as u64,
            }
        }
    }

    /// Runs a transfer next to `video_kbps` for `secs`; returns the mean rate and worst RTT over
    /// the second half.
    fn run(
        gov: &mut BulkRateGovernor,
        link: &mut SimLink,
        start: Instant,
        ceiling_kbps: u64,
        relayed: bool,
        video_kbps: f64,
        secs: u64,
    ) -> (f64, f64) {
        let mut sample = link.step(video_kbps, 10.0);
        let (mut sum, mut n, mut worst) = (0.0, 0.0, 0.0f64);
        let ticks = secs * 100;
        for i in 0..ticks {
            let now = start + Duration::from_millis(i * 10);
            let rate = gov.next_kbps(now, ceiling_kbps, relayed, Some(sample)) as f64;
            sample = link.step(rate + video_kbps, 10.0);
            if i >= ticks / 2 {
                sum += rate;
                n += 1.0;
                worst = worst.max(sample.rtt_ms);
            }
        }
        (sum / n, worst)
    }

    #[test]
    fn a_long_round_trip_alone_does_not_slow_a_transfer() {
        for base_rtt_ms in [5.0, 60.0, 250.0] {
            let mut gov = BulkRateGovernor::default();
            let mut link = SimLink::new(100_000.0, base_rtt_ms);
            let (rate, _) = run(
                &mut gov,
                &mut link,
                Instant::now(),
                16_000,
                true,
                4_000.0,
                20,
            );
            assert!(rate > 15_900.0, "rtt {base_rtt_ms} ms: {rate} kbps");
        }
    }

    #[test]
    fn a_transfer_uses_what_the_screen_leaves_and_keeps_the_queue_short() {
        let mut gov = BulkRateGovernor::default();
        let mut link = SimLink::new(30_000.0, 40.0);
        let start = Instant::now();
        let (rate, worst) = run(&mut gov, &mut link, start, 120_000, false, 8_000.0, 60);
        assert!((14_000.0..22_500.0).contains(&rate), "{rate} kbps");
        assert!(gov.gave_way_at().is_some());
        assert!(worst < 40.0 + 80.0, "worst RTT {worst} ms");
    }

    #[test]
    fn a_relay_that_drops_the_excess_still_carries_a_useful_rate() {
        let mut gov = BulkRateGovernor::default();
        let mut link = SimLink::new(1_000_000.0, 40.0);
        link.granted_kbps = Some(12_000.0);
        let (rate, _) = run(
            &mut gov,
            &mut link,
            Instant::now(),
            20_000,
            true,
            4_000.0,
            60,
        );
        assert!((5_000.0..9_000.0).contains(&rate), "{rate} kbps");
    }

    #[test]
    fn one_delay_spike_costs_one_step_however_many_chunks_see_it() {
        let mut gov = BulkRateGovernor::default();
        let start = Instant::now();
        let mut link = SimLink::new(100_000.0, 20.0);
        let (before, _) = run(&mut gov, &mut link, start, 16_000, true, 1_000.0, 10);
        let spike = BulkLinkSample {
            rtt_ms: 300.0,
            ..link.step(1_000.0, 1.0)
        };
        let now = start + Duration::from_secs(11);
        let mut rate = 0;
        for i in 0..50 {
            rate = gov.next_kbps(now + Duration::from_millis(i), 16_000, true, Some(spike));
        }
        assert!(rate as f64 >= before * 0.5, "{before} -> {rate} kbps");
    }

    #[test]
    fn moving_between_relay_and_direct_starts_a_new_measurement() {
        let mut gov = BulkRateGovernor::default();
        let start = Instant::now();
        let mut direct = SimLink::new(200_000.0, 5.0);
        run(&mut gov, &mut direct, start, 120_000, false, 1_000.0, 10);
        // The relay's longer RTT must not count as queueing on the old path.
        let mut relay = SimLink::new(200_000.0, 80.0);
        let later = start + Duration::from_secs(10);
        let (rate, _) = run(&mut gov, &mut relay, later, 16_000, true, 1_000.0, 6);
        assert!(rate > 15_900.0, "{rate} kbps");
    }
}
