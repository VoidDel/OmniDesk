//! Queuing-delay-driven adaptive bitrate and frame rate controller (`VideoQoS`).

//!
//! The delay samples come one per received frame, and on public paths they are request-to-frame
//! latencies that include the host's capture and encode time. A single slow encode is therefore
//! not congestion: the controller only acts on the median of a short time window, and only when
//! the delay above the path's base RTT is well past what encoding alone adds.

use std::collections::VecDeque;

/// Samples kept for the base (uncongested) RTT: a few seconds at 60 fps, so the base comes from
/// small frames and idle replies rather than from the frames being encoded right now.
const WINDOW_SAMPLES: usize = 240;
/// Bitrate and frame rate are adjusted at most once per this much stream time.
const ADJUST_WINDOW_MS: u64 = 300;
/// Median queuing delay that counts as a filling queue. Encoding a large frame on the host alone
/// adds tens of milliseconds, which used to cut the bitrate as soon as the screen moved.
const CONGESTED_DELAY_MS: f64 = 80.0;
/// Median queuing delay that counts as heavy congestion.
const SEVERE_DELAY_MS: f64 = 180.0;

/// Interactive stream quality preset selecting FPS/bitrate caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoQualityPreset {
    Ultra,
    #[default]
    Balanced,
    LowLatency,
    Custom,
}

#[derive(Debug, Clone)]
pub struct VideoQosSnapshot {
    pub base_rtt_ms: f64,
    pub queuing_delay_ms: f64,
    pub target_fps: u32,
    pub target_bitrate_kbps: u32,
    pub needs_quality_refresh: bool,
}

#[derive(Debug)]
pub struct VideoQosController {
    rtt_samples_ms: VecDeque<f64>,
    ratio: f64,
    max_fps: u32,
    current_fps: u32,
    width: u32,
    height: u32,
    consecutive_congested: u32,
    idle_ms: u64,
    refreshed_since_idle: bool,
    degraded_since_refresh: bool,
    max_bitrate_kbps: u32,
    /// What the path allows, whatever quality the user chose.
    path_cap_kbps: Option<u32>,
    preset: VideoQualityPreset,
    path_profile: Option<(bool, bool)>,
    /// Queuing delays seen since the last adjustment.
    window_delays_ms: Vec<f64>,
    window_elapsed_ms: u64,
    window_had_motion: bool,
}

impl VideoQosController {
    pub fn new(width: u32, height: u32, max_fps: u32) -> Self {
        let clamped_max = max_fps.clamp(5, 144);
        Self {
            rtt_samples_ms: VecDeque::with_capacity(WINDOW_SAMPLES),
            ratio: 1.0,
            max_fps: clamped_max,
            current_fps: clamped_max.min(60),
            width: width.max(320),
            height: height.max(240),
            consecutive_congested: 0,
            idle_ms: 0,
            refreshed_since_idle: true,
            degraded_since_refresh: false,
            max_bitrate_kbps: 100_000,
            path_cap_kbps: None,
            preset: VideoQualityPreset::Balanced,
            path_profile: None,
            window_delays_ms: Vec::with_capacity(32),
            window_elapsed_ms: 0,
            window_had_motion: false,
        }
    }

    pub fn preset(&self) -> VideoQualityPreset {
        self.preset
    }

    pub fn max_fps(&self) -> u32 {
        self.max_fps
    }

    pub fn max_bitrate_kbps(&self) -> u32 {
        self.max_bitrate_kbps
    }

    /// Applies an interactive quality preset (`Ultra` 144fps/100Mbps, `Balanced` 60fps/45Mbps,
    /// `LowLatency` 120fps/15Mbps, or keeps custom bounds on `Custom`).
    pub fn apply_quality_preset(&mut self, preset: VideoQualityPreset) {
        self.preset = preset;
        self.path_profile = None;
        match preset {
            VideoQualityPreset::Ultra => {
                self.max_fps = 144;
                self.current_fps = self.current_fps.clamp(60, 144);
                self.max_bitrate_kbps = 100_000;
                self.ratio = self.ratio.max(3.5);
            }
            VideoQualityPreset::Balanced => {
                self.max_fps = 60;
                self.current_fps = self.current_fps.min(60);
                self.max_bitrate_kbps = 45_000;
                self.ratio = self.ratio.clamp(0.5, 2.2);
            }
            VideoQualityPreset::LowLatency => {
                self.max_fps = 120;
                self.current_fps = self.current_fps.clamp(60, 120);
                self.max_bitrate_kbps = 15_000;
                self.ratio = self.ratio.clamp(0.4, 1.5);
            }
            VideoQualityPreset::Custom => {}
        }
    }

    pub fn set_max_fps(&mut self, fps: u32) {
        let clamped = fps.clamp(15, 144);
        self.max_fps = clamped;
        self.current_fps = clamped.min(self.current_fps.max(15));
        self.preset = VideoQualityPreset::Custom;
    }

    pub fn set_max_bitrate_kbps(&mut self, kbps: u32) {
        let clamped = kbps.clamp(500, 100_000);
        self.max_bitrate_kbps = clamped;
        self.path_profile = None;
        let base = f64::from(self.base_bitrate_kbps().max(1));
        self.ratio = (f64::from(clamped) / base).clamp(0.15, 8.0);
        self.preset = VideoQualityPreset::Custom;
    }

    /// Limits the bitrate to what the path can carry; quality presets do not lift this. A relay
    /// drops the excess without adding delay, so the delay samples would never show it.
    pub fn set_path_cap_kbps(&mut self, cap: Option<u32>) {
        self.path_cap_kbps = cap;
    }

    fn ceiling_kbps(&self) -> u32 {
        self.max_bitrate_kbps
            .min(self.path_cap_kbps.unwrap_or(u32::MAX))
            .max(300)
    }

    /// Computes resolution-scaled `(initial_kbps, max_kbps)` for LAN, BlindRelay, or WAN Direct paths.
    pub fn recommended_path_limits(
        width: u32,
        height: u32,
        is_lan: bool,
        is_relay: bool,
    ) -> (u32, u32) {
        let area_scale = (f64::from(width.max(640)) * f64::from(height.max(360))
            / (1920.0 * 1080.0))
            .clamp(0.5, 4.0);
        if is_lan {
            let initial = ((4_500.0 * area_scale.sqrt()).round() as u32).clamp(3_000, 12_000);
            (initial, 45_000)
        } else if is_relay {
            let initial = ((2_000.0 * area_scale.powf(0.60)).round() as u32).clamp(1_500, 6_000);
            let max = ((6_000.0 * area_scale.powf(0.75)).round() as u32).clamp(6_000, 20_000);
            (initial, max)
        } else {
            let initial = ((2_500.0 * area_scale.powf(0.65)).round() as u32).clamp(2_000, 8_000);
            let max = ((10_000.0 * area_scale.powf(0.65)).round() as u32).clamp(8_000, 30_000);
            (initial, max)
        }
    }

    /// Applies resolution-aware bitrate bounds matching the active transport path and automatically
    /// rescales them when `set_dimensions` observes a monitor resolution change.
    pub fn with_path_profile(mut self, is_lan: bool, is_relay: bool) -> Self {
        self.path_profile = Some((is_lan, is_relay));
        let (init, max) = Self::recommended_path_limits(self.width, self.height, is_lan, is_relay);
        self.with_bitrate_limits(init, max)
    }

    /// Starts at `initial_kbps` and never targets more than `max_kbps`. Used for relayed and WAN
    /// paths, where the resolution-based default (3 Mbps at 1080p, growing up to 8x) makes
    /// keyframes so large that losing any of their hundreds of UDP chunks stalls the stream.
    pub fn with_bitrate_limits(mut self, initial_kbps: u32, max_kbps: u32) -> Self {
        self.max_bitrate_kbps = max_kbps.max(300);
        let base = f64::from(self.base_bitrate_kbps().max(1));
        self.ratio = (f64::from(initial_kbps.min(self.max_bitrate_kbps)) / base).clamp(0.15, 8.0);
        self
    }

    /// Current bitrate target without recording a new delay sample.
    pub fn current_bitrate_kbps(&self) -> u32 {
        ((f64::from(self.base_bitrate_kbps()) * self.ratio) as u32).clamp(300, self.ceiling_kbps())
    }

    pub fn set_dimensions(&mut self, width: u32, height: u32) {
        self.width = width.max(320);
        self.height = height.max(240);
        if let Some((is_lan, is_relay)) = self.path_profile {
            self.max_bitrate_kbps =
                Self::recommended_path_limits(self.width, self.height, is_lan, is_relay).1;
        }
    }

    pub fn base_bitrate_kbps(&self) -> u32 {
        let pixels = u64::from(self.width) * u64::from(self.height);
        let baseline = ((pixels * 4500) / (1920 * 1080)).clamp(800, 32_000);
        baseline as u32
    }

    pub fn min_rtt_ms(&self) -> f64 {
        self.rtt_samples_ms
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min)
            .min(1000.0)
    }

    /// The host is making the still picture sharper by itself. A keyframe would start that over
    /// with a coarser picture and several times the bytes, so none is asked for until the picture
    /// has changed again.
    pub fn on_refinement(&mut self) {
        self.refreshed_since_idle = true;
        self.degraded_since_refresh = false;
    }

    /// Updates QoS targets from an observed round-trip sample and frame motion state. A frame that
    /// only refines a still picture is no motion: it says little about what the path carries.
    pub fn on_delay_sample(
        &mut self,
        rtt_ms: f64,
        had_motion: bool,
        elapsed_ms: u64,
    ) -> VideoQosSnapshot {
        let sample = rtt_ms.max(0.5);
        if self.rtt_samples_ms.len() >= WINDOW_SAMPLES {
            self.rtt_samples_ms.pop_front();
        }
        self.rtt_samples_ms.push_back(sample);

        let base_rtt = self.min_rtt_ms();
        let queuing_delay = (sample - base_rtt).max(0.0);

        self.window_delays_ms.push(queuing_delay);
        self.window_elapsed_ms = self.window_elapsed_ms.saturating_add(elapsed_ms);
        self.window_had_motion |= had_motion;
        if self.window_elapsed_ms >= ADJUST_WINDOW_MS {
            self.adjust_from_window();
        }

        if had_motion {
            self.idle_ms = 0;
            self.refreshed_since_idle = false;
        } else {
            self.idle_ms = self.idle_ms.saturating_add(elapsed_ms);
        }

        // Only request an expensive full-screen IDR/KEY_FRAME refresh after genuine congestion
        // degradation — never after every ordinary 250ms mouse pause on clean streams!
        let needs_quality_refresh =
            self.degraded_since_refresh && !self.refreshed_since_idle && self.idle_ms >= 250;
        if needs_quality_refresh {
            self.refreshed_since_idle = true;
            self.degraded_since_refresh = false;
        }

        let target_bitrate_kbps = self.current_bitrate_kbps();
        // Do not let the ratio drift far above the cap, so congestion backs off immediately.
        let cap_ratio = f64::from(self.ceiling_kbps()) / f64::from(self.base_bitrate_kbps().max(1));
        self.ratio = self.ratio.min(cap_ratio.max(0.15));

        VideoQosSnapshot {
            base_rtt_ms: base_rtt,
            queuing_delay_ms: queuing_delay,
            target_fps: self.current_fps,
            target_bitrate_kbps,
            needs_quality_refresh,
        }
    }

    /// Applies one bitrate / frame rate step from the median queuing delay of the window just
    /// closed, then starts a new window.
    fn adjust_from_window(&mut self) {
        let delays = &mut self.window_delays_ms;
        delays.sort_by(f64::total_cmp);
        let median = delays.get(delays.len() / 2).copied().unwrap_or(0.0);

        if median > SEVERE_DELAY_MS {
            self.consecutive_congested += 1;
            self.degraded_since_refresh = true;
            self.ratio = (self.ratio * 0.7).max(0.15);
            if self.consecutive_congested >= 2 {
                self.current_fps = (self.current_fps * 2 / 3).max(10);
            }
        } else if median > CONGESTED_DELAY_MS {
            self.consecutive_congested += 1;
            self.degraded_since_refresh = true;
            self.ratio = (self.ratio * 0.9).max(0.20);
        } else {
            self.consecutive_congested = 0;
            if self.window_had_motion {
                self.ratio = (self.ratio * 1.15).min(8.0);
            }
            if median < 20.0 {
                self.current_fps = (self.current_fps + 5).min(self.max_fps);
            }
        }

        self.window_delays_ms.clear();
        self.window_elapsed_ms = 0;
        self.window_had_motion = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_under_congestion_and_triggers_idle_quality_boost() {
        let mut qos = VideoQosController::new(1920, 1080, 60);
        let initial = qos.on_delay_sample(12.0, true, 16);
        let mut congested = initial.clone();
        for _ in 0..20 {
            congested = qos.on_delay_sample(260.0, true, 16);
        }
        assert!(congested.target_bitrate_kbps < initial.target_bitrate_kbps);
        assert!(congested.queuing_delay_ms > 150.0);

        let _ = qos.on_delay_sample(14.0, false, 150);
        let settled = qos.on_delay_sample(14.0, false, 150);
        assert!(settled.needs_quality_refresh);
    }

    #[test]
    fn refining_a_still_picture_asks_for_no_keyframe_and_keeps_the_bitrate() {
        let mut qos = VideoQosController::new(1920, 1080, 60);
        qos.on_delay_sample(12.0, true, 16);
        for _ in 0..40 {
            qos.on_delay_sample(260.0, true, 16);
        }
        let mut refine = || {
            qos.on_refinement();
            let snap = qos.on_delay_sample(14.0, false, 50);
            assert!(!snap.needs_quality_refresh);
            snap.target_bitrate_kbps
        };
        // The first windows still hold samples from the congestion.
        let settled = (0..12).map(|_| refine()).last().unwrap();
        for _ in 0..100 {
            assert_eq!(refine(), settled);
        }
    }

    #[test]
    fn encode_time_and_slow_frames_do_not_cut_bitrate_during_motion() {
        let mut qos = VideoQosController::new(1920, 1080, 60).with_path_profile(false, false);
        // Idle replies set the base RTT; moving frames then carry ~40 ms of encode time, and
        // every fourth one is a slow 150 ms outlier.
        for _ in 0..10 {
            qos.on_delay_sample(20.0, false, 16);
        }
        let start = qos.current_bitrate_kbps();
        let mut last = start;
        for i in 0..120 {
            let rtt = if i % 4 == 0 { 170.0 } else { 60.0 };
            last = qos.on_delay_sample(rtt, true, 16).target_bitrate_kbps;
        }
        assert!(last > start, "bitrate fell from {start} to {last} kbps");
    }

    #[test]
    fn single_samples_never_move_the_bitrate() {
        let mut qos = VideoQosController::new(1920, 1080, 60);
        let start = qos.on_delay_sample(20.0, true, 16).target_bitrate_kbps;
        let spike = qos.on_delay_sample(400.0, true, 16).target_bitrate_kbps;
        assert_eq!(spike, start);
    }

    #[test]
    fn no_quality_choice_exceeds_what_the_path_carries() {
        let mut qos = VideoQosController::new(1920, 1080, 60).with_path_profile(false, true);
        qos.set_path_cap_kbps(Some(2_400));
        let run = |qos: &mut VideoQosController| {
            (0..600)
                .map(|_| qos.on_delay_sample(40.0, true, 16).target_bitrate_kbps)
                .last()
                .unwrap()
        };
        assert_eq!(run(&mut qos), 2_400);
        qos.apply_quality_preset(VideoQualityPreset::Ultra);
        assert_eq!(qos.current_bitrate_kbps(), 2_400);
        qos.set_max_bitrate_kbps(50_000);
        assert_eq!(run(&mut qos), 2_400);
        // A lower choice still counts.
        qos.set_max_bitrate_kbps(1_000);
        assert_eq!(run(&mut qos), 1_000);

        // The session moved to a direct path.
        qos.set_max_bitrate_kbps(10_000);
        run(&mut qos);
        qos.set_path_cap_kbps(None);
        assert_eq!(run(&mut qos), 10_000);

        // Smaller than the encoder's minimum.
        qos.set_path_cap_kbps(Some(100));
        assert_eq!(run(&mut qos), 300);
    }

    #[test]
    fn recommended_path_limits_scale_with_resolution_and_path() {
        let (lan_hd_init, lan_hd_max) =
            VideoQosController::recommended_path_limits(1920, 1080, true, false);
        let (lan_4k_init, lan_4k_max) =
            VideoQosController::recommended_path_limits(3840, 2160, true, false);
        assert_eq!(lan_hd_init, 4_500);
        assert_eq!(lan_hd_max, 45_000);
        assert_eq!(lan_4k_max, 45_000);
        assert!(lan_4k_init > lan_hd_init);

        let (rel_hd_init, rel_hd_max) =
            VideoQosController::recommended_path_limits(1920, 1080, false, true);
        let (rel_2k_init, rel_2k_max) =
            VideoQosController::recommended_path_limits(2560, 1440, false, true);
        let (rel_4k_init, rel_4k_max) =
            VideoQosController::recommended_path_limits(3840, 2160, false, true);
        assert_eq!((rel_hd_init, rel_hd_max), (2_000, 6_000));
        assert!(rel_2k_init > rel_hd_init && rel_2k_max > rel_hd_max);
        assert!(rel_4k_init > rel_2k_init && rel_4k_max > rel_2k_max);

        let (wan_hd_init, wan_hd_max) =
            VideoQosController::recommended_path_limits(1920, 1080, false, false);
        let (wan_4k_init, wan_4k_max) =
            VideoQosController::recommended_path_limits(3840, 2160, false, false);
        assert_eq!((wan_hd_init, wan_hd_max), (2_500, 10_000));
        assert!(wan_4k_init > wan_hd_init && wan_4k_max > wan_hd_max);

        let mut qos = VideoQosController::new(1920, 1080, 144).with_path_profile(false, true);
        assert_eq!(qos.max_bitrate_kbps(), rel_hd_max);
        qos.set_dimensions(3840, 2160);
        assert_eq!(qos.max_bitrate_kbps(), rel_4k_max);

        qos.apply_quality_preset(VideoQualityPreset::Balanced);
        assert_eq!(qos.max_bitrate_kbps(), 45_000);
    }
}
