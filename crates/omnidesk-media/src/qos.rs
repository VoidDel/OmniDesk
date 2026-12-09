//! Queuing-delay-driven adaptive bitrate and frame rate controller (`VideoQoS`).

use std::collections::VecDeque;

const WINDOW_SAMPLES: usize = 20;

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
    preset: VideoQualityPreset,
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
            preset: VideoQualityPreset::Balanced,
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

    /// Applies an interactive quality preset (`Ultra` 144fps/100Mbps, `Balanced` 60fps/30Mbps,
    /// `LowLatency` 120fps/15Mbps, or keeps custom bounds on `Custom`).
    pub fn apply_quality_preset(&mut self, preset: VideoQualityPreset) {
        self.preset = preset;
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
                self.max_bitrate_kbps = 30_000;
                self.ratio = self.ratio.clamp(0.5, 2.0);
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
        let base = f64::from(self.base_bitrate_kbps().max(1));
        self.ratio = (f64::from(clamped) / base).clamp(0.15, 8.0);
        self.preset = VideoQualityPreset::Custom;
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
        ((f64::from(self.base_bitrate_kbps()) * self.ratio) as u32)
            .clamp(300, self.max_bitrate_kbps)
    }

    pub fn set_dimensions(&mut self, width: u32, height: u32) {
        self.width = width.max(320);
        self.height = height.max(240);
    }

    pub fn base_bitrate_kbps(&self) -> u32 {
        let pixels = u64::from(self.width) * u64::from(self.height);
        let baseline = ((pixels * 3000) / (1920 * 1080)).clamp(600, 24_000);
        baseline as u32
    }

    pub fn min_rtt_ms(&self) -> f64 {
        self.rtt_samples_ms
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min)
            .min(1000.0)
    }

    /// Updates QoS targets from an observed round-trip sample and frame motion state.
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

        if queuing_delay > 120.0 {
            self.consecutive_congested += 1;
            self.degraded_since_refresh = true;
            self.ratio = (self.ratio * 0.65).max(0.15);
            if self.consecutive_congested >= 2 {
                self.current_fps = (self.current_fps * 2 / 3).max(10);
            }
        } else if queuing_delay > 45.0 {
            self.consecutive_congested += 1;
            self.degraded_since_refresh = true;
            self.ratio = (self.ratio * 0.88).max(0.20);
        } else {
            self.consecutive_congested = 0;
            if had_motion {
                self.ratio = (self.ratio * 1.08).min(8.0);
            }
            if queuing_delay < 15.0 {
                self.current_fps = (self.current_fps + 5).min(self.max_fps);
            }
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

        let target_bitrate_kbps = ((f64::from(self.base_bitrate_kbps()) * self.ratio) as u32)
            .clamp(300, self.max_bitrate_kbps);
        // Do not let the ratio drift far above the cap, so congestion backs off immediately.
        let cap_ratio =
            f64::from(self.max_bitrate_kbps) / f64::from(self.base_bitrate_kbps().max(1));
        self.ratio = self.ratio.min(cap_ratio.max(0.15));

        VideoQosSnapshot {
            base_rtt_ms: base_rtt,
            queuing_delay_ms: queuing_delay,
            target_fps: self.current_fps,
            target_bitrate_kbps,
            needs_quality_refresh,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_under_congestion_and_triggers_idle_quality_boost() {
        let mut qos = VideoQosController::new(1920, 1080, 60);
        let initial = qos.on_delay_sample(12.0, true, 16);
        let congested = qos.on_delay_sample(180.0, true, 16);
        assert!(congested.target_bitrate_kbps < initial.target_bitrate_kbps);
        assert!(congested.queuing_delay_ms > 150.0);

        let _ = qos.on_delay_sample(14.0, false, 150);
        let settled = qos.on_delay_sample(14.0, false, 150);
        assert!(settled.needs_quality_refresh);
    }
}
