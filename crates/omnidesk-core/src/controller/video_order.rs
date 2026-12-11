//! Puts video frames back into order before decoding, and the remote cursor picture.

use omnidesk_proto::{ChromaSubsampling, CodecFormat};
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteCursorSnapshot {
    pub cursor_id: u64,
    pub x: i32,
    pub y: i32,
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    pub visible: bool,
    pub png_data_url: Option<String>,
}

pub(super) fn encode_cursor_png_data_url(width: u16, height: u16, rgba: &[u8]) -> Option<String> {
    use base64::Engine as _;
    use image::ImageEncoder as _;
    let w = u32::from(width);
    let h = u32::from(height);
    if w == 0 || h == 0 || rgba.len() < (w * h * 4) as usize {
        return None;
    }
    let mut png = Vec::new();
    image::codecs::png::PngEncoder::new(&mut png)
        .write_image(
            &rgba[..(w * h * 4) as usize],
            w,
            h,
            image::ExtendedColorType::Rgba8,
        )
        .ok()?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
    Some(format!("data:image/png;base64,{b64}"))
}

#[derive(Debug, Clone)]
pub(crate) struct PendingOrderedFrame {
    pub seq: u64,
    /// When the picture was captured. The host repeats it on frames that only refine that picture.
    pub pts_us: u64,
    pub width: u32,
    pub height: u32,
    pub codec: CodecFormat,
    pub chroma: ChromaSubsampling,
    pub keyframe: bool,
    pub tiles: Vec<omnidesk_proto::VideoTileWire>,
    pub bitstream: Vec<u8>,
}

impl PendingOrderedFrame {
    pub(crate) fn is_bitstream(&self) -> bool {
        !self.bitstream.is_empty() && self.codec != CodecFormat::TileLz4
    }

    pub(crate) fn has_payload(&self) -> bool {
        self.keyframe || self.is_bitstream() || !self.tiles.is_empty()
    }
}

pub(crate) const MAX_REORDER_FRAMES: usize = 4;

#[derive(Debug)]
pub(crate) enum SeqOrderDecision {
    /// One or more consecutive payload frames ready to decode/apply in exact `seq` order.
    Ready(Vec<PendingOrderedFrame>),
    /// Static 0-byte keepalive, duplicate stale packet, or out-of-order frame buffered within grace budget.
    NoOpIdle,
    /// Unrecovered reference frame gap: caller must reset reference state and request an IDR keyframe.
    NeedKeyframeGap { expected_seq: u64, got_seq: u64 },
}

#[derive(Debug, Default)]
pub(crate) struct VideoSeqTracker {
    pub last_seq: Option<u64>,
    pub reorder_buf: std::collections::BTreeMap<u64, PendingOrderedFrame>,
    /// `pts_us` of the picture shown last.
    shown_pts_us: Option<u64>,
    pub gap_since: Option<Instant>,
    pub seq_reset_pending: bool,
    /// True once the host exhibits v0.2.7+ non-incrementing static keepalives (`seq == last_seq`).
    pub host_static_seq_fixed: bool,
    /// Holds a single `seq == prev + 1` 0-byte keepalive until the next packet disambiguates v0.2.6 vs v0.2.7+.
    pub tentative_legacy_keepalive_seq: Option<u64>,
}

impl VideoSeqTracker {
    pub(crate) fn reset_stream_state(&mut self) {
        self.last_seq = None;
        self.reorder_buf.clear();
        self.gap_since = None;
        self.seq_reset_pending = false;
        self.tentative_legacy_keepalive_seq = None;
    }

    pub(crate) fn mark_remote_epoch_reset(&mut self) {
        self.seq_reset_pending = true;
    }

    /// Notes that `frames` are shown now. Returns whether any of them carries a new picture rather
    /// than refining the one already shown.
    pub(crate) fn shows_new_picture(&mut self, frames: &[PendingOrderedFrame]) -> bool {
        let mut new = false;
        for f in frames {
            new |= self.shown_pts_us.replace(f.pts_us) != Some(f.pts_us);
        }
        new
    }

    fn insert_reorder_bounded(&mut self, frame: PendingOrderedFrame) {
        if !frame.has_payload() || self.reorder_buf.contains_key(&frame.seq) {
            return;
        }
        if self.reorder_buf.len() >= MAX_REORDER_FRAMES
            && let Some(&oldest_key) = self.reorder_buf.keys().next()
        {
            self.reorder_buf.remove(&oldest_key);
        }
        self.reorder_buf.insert(frame.seq, frame);
    }

    fn drain_consecutive_after(
        &mut self,
        mut cur_seq: u64,
        ready: &mut Vec<PendingOrderedFrame>,
    ) -> u64 {
        while let Some(next) = self.reorder_buf.remove(&(cur_seq + 1)) {
            cur_seq += 1;
            if next.has_payload() {
                ready.push(next);
            }
        }
        cur_seq
    }

    pub(crate) fn push(
        &mut self,
        frame: PendingOrderedFrame,
        awaiting_keyframe: bool,
        now: Instant,
        reorder_budget: Duration,
    ) -> SeqOrderDecision {
        let is_real_kf = frame.keyframe
            && (frame.is_bitstream()
                || !frame.tiles.is_empty()
                || frame.codec == CodecFormat::TileLz4);
        let has_payload = frame.has_payload();

        // 1. Keyframes reset the reference chain independently of prior sequence history.
        if is_real_kf {
            self.seq_reset_pending = false;
            self.tentative_legacy_keepalive_seq = None;
            let base_seq = frame.seq;
            let max_follow = base_seq.saturating_add((MAX_REORDER_FRAMES as u64) * 2);
            self.reorder_buf
                .retain(|&k, _| k > base_seq && k <= max_follow);
            let mut ready = vec![frame];
            let final_seq = self.drain_consecutive_after(base_seq, &mut ready);
            self.last_seq = Some(final_seq);
            self.gap_since = if self.reorder_buf.is_empty() {
                None
            } else {
                Some(now)
            };
            return SeqOrderDecision::Ready(ready);
        }

        // 2. While awaiting an IDR keyframe, hold up to 4 early inter frames in case a small
        //    P-frame `N+1` overtook a multi-chunk IDR `N` currently completing NACK reassembly.
        if awaiting_keyframe {
            self.insert_reorder_bounded(frame);
            return SeqOrderDecision::NoOpIdle;
        }

        let Some(mut prev) = self.last_seq else {
            if !has_payload {
                return SeqOrderDecision::NoOpIdle;
            }
            let got = frame.seq;
            self.insert_reorder_bounded(frame);
            return SeqOrderDecision::NeedKeyframeGap {
                expected_seq: 0,
                got_seq: got,
            };
        };

        // Resolve any tentative v0.2.6 vs v0.2.7+ static keepalive from the preceding packet.
        if let Some(t_seq) = self.tentative_legacy_keepalive_seq {
            if !has_payload && frame.seq == t_seq {
                // Same keepalive seq repeated -> v0.2.7+ host whose motion frame `t_seq` hasn't arrived!
                self.tentative_legacy_keepalive_seq = None;
                self.host_static_seq_fixed = true;
            } else if has_payload && frame.seq == t_seq {
                // Motion frame `t_seq` arrived right after keepalive `t_seq` -> v0.2.7+ host!
                self.tentative_legacy_keepalive_seq = None;
                self.host_static_seq_fixed = true;
            } else if frame.seq > t_seq {
                // Next packet advanced past `t_seq` -> legacy v0.2.5/v0.2.6 host consumed `t_seq` on keepalive.
                self.tentative_legacy_keepalive_seq = None;
                prev = t_seq;
                self.last_seq = Some(prev);
                if self.reorder_buf.is_empty() {
                    self.gap_since = None;
                }
            }
        }

        // Legacy v0.2.5/v0.2.6 hosts reset `frame_seq = 0` on SetVideoCodec / SelectDisplay / SetResolution:
        // if post-reset P-frame `1..7` overtakes post-reset keyframe `0`, hold it briefly for keyframe `0`.
        if self.seq_reset_pending && prev >= 8 && frame.seq > 0 && frame.seq < 8 && has_payload {
            self.insert_reorder_bounded(frame);
            let gap_started = *self.gap_since.get_or_insert(now);
            if now.saturating_duration_since(gap_started) >= reorder_budget {
                let got = self.reorder_buf.keys().next().copied().unwrap_or(1);
                self.reset_stream_state();
                return SeqOrderDecision::NeedKeyframeGap {
                    expected_seq: 0,
                    got_seq: got,
                };
            }
            return SeqOrderDecision::NoOpIdle;
        }

        // 3. Static 0-byte keepalive handling.
        if !has_payload {
            if frame.seq <= prev {
                if frame.seq == prev {
                    self.host_static_seq_fixed = true;
                }
                return SeqOrderDecision::NoOpIdle;
            }
            if !self.host_static_seq_fixed && frame.seq == prev + 1 && self.reorder_buf.is_empty() {
                self.tentative_legacy_keepalive_seq = Some(frame.seq);
                self.gap_since.get_or_insert(now);
                return SeqOrderDecision::NoOpIdle;
            }
            // Either `host_static_seq_fixed` is true (so `frame.seq > prev` proves payload frame
            // `prev + 1..=frame.seq` was emitted by the host), or `frame.seq > prev + 1`.
            let gap_started = *self.gap_since.get_or_insert(now);
            if now.saturating_duration_since(gap_started) >= reorder_budget {
                let got = frame.seq;
                self.reset_stream_state();
                return SeqOrderDecision::NeedKeyframeGap {
                    expected_seq: prev + 1,
                    got_seq: got,
                };
            }
            return SeqOrderDecision::NoOpIdle;
        }

        // 4. Payload inter-frame / delta-tile ordering.
        if frame.seq <= prev {
            // Late duplicate or stale pre-keyframe delta: drop silently without corrupting decoder DPB!
            return SeqOrderDecision::NoOpIdle;
        }

        if frame.seq == prev + 1 {
            let mut ready = vec![frame];
            let final_seq = self.drain_consecutive_after(prev + 1, &mut ready);
            self.last_seq = Some(final_seq);
            self.gap_since = if self.reorder_buf.is_empty() {
                None
            } else {
                Some(now)
            };
            return SeqOrderDecision::Ready(ready);
        }

        // `frame.seq > prev + 1`: out-of-order future frame! Buffer while NACK recovers `prev + 1`.
        let got_seq = frame.seq;
        self.reorder_buf.entry(got_seq).or_insert(frame);
        let gap_started = *self.gap_since.get_or_insert(now);
        if self.reorder_buf.len() > MAX_REORDER_FRAMES
            || now.saturating_duration_since(gap_started) >= reorder_budget
        {
            self.reset_stream_state();
            return SeqOrderDecision::NeedKeyframeGap {
                expected_seq: prev + 1,
                got_seq,
            };
        }
        SeqOrderDecision::NoOpIdle
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_h264_frame(seq: u64, keyframe: bool, payload: bool) -> PendingOrderedFrame {
        PendingOrderedFrame {
            seq,
            pts_us: seq * 16_666,
            width: 1920,
            height: 1080,
            codec: CodecFormat::H264,
            chroma: ChromaSubsampling::Yuv420,
            keyframe,
            tiles: Vec::new(),
            bitstream: if payload {
                vec![0, 0, 0, 1, seq as u8]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn frames_that_repeat_the_timestamp_show_no_new_picture() {
        let mut tracker = VideoSeqTracker::default();
        let frame = |seq, pts_us| PendingOrderedFrame {
            pts_us,
            ..dummy_h264_frame(seq, false, true)
        };
        assert!(tracker.shows_new_picture(&[frame(0, 0)]));
        assert!(!tracker.shows_new_picture(&[frame(1, 0)]));
        assert!(tracker.shows_new_picture(&[frame(2, 0), frame(3, 50), frame(4, 50)]));
        assert!(!tracker.shows_new_picture(&[frame(5, 50), frame(6, 50)]));
        assert!(!tracker.shows_new_picture(&[]));
        assert!(tracker.shows_new_picture(&[frame(7, 90)]));
    }

    #[test]
    fn video_seq_tracker_reorders_jittered_p_frames_and_recovers_on_gap() {
        let mut tracker = VideoSeqTracker::default();
        let t0 = Instant::now();
        let budget = Duration::from_millis(40);

        // Initial keyframe seq=0 ready immediately.
        match tracker.push(dummy_h264_frame(0, true, true), false, t0, budget) {
            SeqOrderDecision::Ready(frames) => {
                assert_eq!(frames.iter().map(|f| f.seq).collect::<Vec<_>>(), vec![0]);
            }
            other => panic!("expected Ready([0]), got {other:?}"),
        }

        // Out-of-order P-frame seq=2 arrives before seq=1: must hold in reorder_buf, NOT decode!
        assert!(matches!(
            tracker.push(dummy_h264_frame(2, false, true), false, t0, budget),
            SeqOrderDecision::NoOpIdle
        ));

        // Missing P-frame seq=1 completes NACK reassembly 12ms later -> drains [1, 2] in order!
        match tracker.push(
            dummy_h264_frame(1, false, true),
            false,
            t0 + Duration::from_millis(12),
            budget,
        ) {
            SeqOrderDecision::Ready(frames) => {
                assert_eq!(frames.iter().map(|f| f.seq).collect::<Vec<_>>(), vec![1, 2]);
            }
            other => panic!("expected Ready([1, 2]), got {other:?}"),
        }

        // Duplicate late retransmit of seq=1 is dropped silently.
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(1, false, true),
                false,
                t0 + Duration::from_millis(15),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));

        // v0.2.7+ static 0-byte keepalive repeats last emitted seq=2 without advancing or gaping.
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(2, false, false),
                false,
                t0 + Duration::from_millis(20),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));
        assert!(tracker.host_static_seq_fixed);

        // Suppose final motion frame seq=3 was lost, and static keepalives arrive with seq=3:
        // first keepalive starts gap timer; after `budget`, tracker triggers IDR keyframe recovery!
        let t_loss = t0 + Duration::from_millis(30);
        assert!(matches!(
            tracker.push(dummy_h264_frame(3, false, false), false, t_loss, budget),
            SeqOrderDecision::NoOpIdle
        ));
        match tracker.push(
            dummy_h264_frame(3, false, false),
            false,
            t_loss + Duration::from_millis(45),
            budget,
        ) {
            SeqOrderDecision::NeedKeyframeGap {
                expected_seq,
                got_seq,
            } => {
                assert_eq!(expected_seq, 3);
                assert_eq!(got_seq, 3);
            }
            other => panic!("expected NeedKeyframeGap, got {other:?}"),
        }
    }

    #[test]
    fn video_seq_tracker_supports_legacy_incrementing_static_keepalives() {
        let mut tracker = VideoSeqTracker::default();
        let t0 = Instant::now();
        let budget = Duration::from_millis(40);

        let _ = tracker.push(dummy_h264_frame(0, true, true), false, t0, budget);
        // Legacy v0.2.5/v0.2.6 host increments seq on 0-byte static keepalives (1, 2) then P-frame 3.
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(1, false, false),
                false,
                t0 + Duration::from_millis(16),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));
        assert!(matches!(
            tracker.push(
                dummy_h264_frame(2, false, false),
                false,
                t0 + Duration::from_millis(32),
                budget
            ),
            SeqOrderDecision::NoOpIdle
        ));
        match tracker.push(
            dummy_h264_frame(3, false, true),
            false,
            t0 + Duration::from_millis(48),
            budget,
        ) {
            SeqOrderDecision::Ready(frames) => {
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].seq, 3);
            }
            other => panic!("expected Ready([3]) after legacy keepalives, got {other:?}"),
        }
    }
}
