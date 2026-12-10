//! Retry policy for hardware codec paths that fail at runtime.
//!
//! A hardware encoder or decoder can fail once for reasons that pass: a GPU reset, a display
//! mode change, a busy media engine. Latching it off for the rest of the session leaves a 1080p
//! or 4K stream on a CPU codec. `HwGate` turns such a failure into a timed back-off instead.
//!
//! The gate keeps hardware off for good when it never worked on this machine (an unsupported
//! codec or driver), or when it keeps failing right after each retry.
//!
//! Only the Windows and macOS encoders consult `fail`; on other targets the failure path is
//! never reached, so its constants and state are legitimately dead there.

#![cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]

use std::time::{Duration, Instant};

/// First retry delay; each further failure in a row doubles it.
const BASE_BACKOFF: Duration = Duration::from_secs(2);
/// Failures in a row after which hardware stays off.
const MAX_STREAK: u8 = 5;
/// A retry that ran this long without failing clears the failure streak.
const STABLE_AFTER: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Clone)]
pub(crate) struct HwGate {
    retry_at: Option<Instant>,
    reenabled_at: Option<Instant>,
    ever_ok: bool,
    streak: u8,
}

impl HwGate {
    /// Records that the hardware path produced good output at least once.
    pub(crate) fn note_ok(&mut self) {
        self.ever_ok = true;
    }

    /// Latches `disabled` and schedules a retry if hardware had worked before.
    pub(crate) fn fail(&mut self, disabled: &mut bool, was_working: bool, now: Instant) {
        self.ever_ok |= was_working;
        if self
            .reenabled_at
            .is_some_and(|t| now.saturating_duration_since(t) >= STABLE_AFTER)
        {
            self.streak = 0;
        }
        self.reenabled_at = None;
        self.streak = self.streak.saturating_add(1);
        *disabled = true;
        self.retry_at = (self.ever_ok && self.streak <= MAX_STREAK)
            .then(|| now + BASE_BACKOFF * (1u32 << (self.streak - 1)));
    }

    /// Clears `disabled` once the back-off has elapsed. Returns `true` when it re-enabled.
    pub(crate) fn refresh(&mut self, disabled: &mut bool, now: Instant) -> bool {
        if !*disabled {
            return false;
        }
        match self.retry_at {
            Some(at) if now >= at => {
                *disabled = false;
                self.retry_at = None;
                self.reenabled_at = Some(now);
                true
            }
            _ => false,
        }
    }

    /// Forgets all history, e.g. when the codec changes.
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_working_hardware_stays_off() {
        let t0 = Instant::now();
        let mut gate = HwGate::default();
        let mut off = false;
        gate.fail(&mut off, false, t0);
        assert!(off);
        assert!(!gate.refresh(&mut off, t0 + Duration::from_secs(3600)));
        assert!(off);
    }

    #[test]
    fn runtime_failure_retries_with_doubling_backoff() {
        let t0 = Instant::now();
        let mut gate = HwGate::default();
        let mut off = false;
        gate.fail(&mut off, true, t0);
        assert!(!gate.refresh(&mut off, t0 + Duration::from_millis(1999)));
        assert!(gate.refresh(&mut off, t0 + BASE_BACKOFF));
        assert!(!off);

        // Fails again right after the retry: the wait doubles.
        let t1 = t0 + BASE_BACKOFF + Duration::from_millis(10);
        gate.fail(&mut off, false, t1);
        assert!(!gate.refresh(&mut off, t1 + Duration::from_millis(3999)));
        assert!(gate.refresh(&mut off, t1 + BASE_BACKOFF * 2));
    }

    #[test]
    fn repeated_failures_latch_off_and_stable_runs_clear_the_streak() {
        let mut now = Instant::now();
        let mut gate = HwGate::default();
        let mut off = false;
        gate.note_ok();
        for _ in 0..MAX_STREAK {
            gate.fail(&mut off, true, now);
            now += Duration::from_secs(3600);
            assert!(gate.refresh(&mut off, now));
        }
        gate.fail(&mut off, true, now);
        assert!(!gate.refresh(&mut off, now + Duration::from_secs(3600)));

        // A long healthy run resets the count.
        let mut gate = HwGate::default();
        let mut off = false;
        for _ in 0..(MAX_STREAK * 2) {
            gate.fail(&mut off, true, now);
            now += Duration::from_secs(3600);
            assert!(gate.refresh(&mut off, now));
            now += STABLE_AFTER;
        }
    }
}
