//! Resumable chunked file transfer, ScavengerPacer congestion-yielding limiter, and CLIPRDR clipboard.

/// Target queuing delay budget (in milliseconds) before bulk file transfers yield to real-time screen frames.
pub const SCAVENGER_TARGET_QUEUE_MS: f64 = 8.0;

pub fn default_target_queue_ms() -> f64 {
    SCAVENGER_TARGET_QUEUE_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_queue_is_sub_frame() {
        let budget = default_target_queue_ms();
        assert!(budget > 0.0 && budget < 16.6);
    }
}
