//! System timer resolution. Windows ticks its timer every 15.6 ms by default, so every short
//! tokio sleep or timeout (send pacing, NACK tail-stall waits) lasts a whole tick: a paced
//! keyframe gained ~15 ms of latency. Other systems already have fine-grained timers.

/// Raises the system timer resolution to 1 ms for the life of this process. On Windows 11 it
/// also opts out of the power throttling that ignores the request while the process has no
/// visible window, as a background host usually has none. Safe to call more than once; a no-op
/// on other systems.
pub fn enable_high_resolution_timer() {
    #[cfg(windows)]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(windows_impl::enable);
    }
}

#[cfg(windows)]
mod windows_impl {
    use windows::Win32::Media::timeBeginPeriod;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, PROCESS_POWER_THROTTLING_STATE,
        ProcessPowerThrottling, SetProcessInformation,
    };

    pub(super) fn enable() {
        let state = PROCESS_POWER_THROTTLING_STATE {
            Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            // Control bit set, state bit clear: never ignore this process's timer requests.
            StateMask: 0,
        };
        // SAFETY: `state` outlives the call and the size matches the information class. Older
        // Windows rejects the class; the timer request below still applies there.
        let _ = unsafe {
            SetProcessInformation(
                GetCurrentProcess(),
                ProcessPowerThrottling,
                (&raw const state).cast(),
                size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
            )
        };
        // SAFETY: plain Win32 call; the matching timeEndPeriod happens at process exit.
        let rc = unsafe { timeBeginPeriod(1) };
        if rc != 0 {
            tracing::debug!(
                rc,
                "timeBeginPeriod(1) failed; timers keep the default resolution"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn short_sleeps_stay_short() {
        enable_high_resolution_timer();
        let mut samples: Vec<Duration> = Vec::new();
        for _ in 0..10 {
            let t = Instant::now();
            tokio::time::sleep(Duration::from_millis(1)).await;
            samples.push(t.elapsed());
        }
        samples.sort();
        // A 15.6 ms tick would put every sample near 15 ms.
        assert!(
            samples[5] < Duration::from_millis(8),
            "1 ms sleep p50 {:?}",
            samples[5]
        );
    }
}
