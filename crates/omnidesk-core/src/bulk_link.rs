//! Rate at which one end of a session sends files.

use omnidesk_fs::{BulkLinkSample, BulkRateGovernor};
use omnidesk_net::{BulkBurstPacer, P2pTransportPath, QuicPeerSession, encode_quic_stream_msg};
use omnidesk_proto::SessionMessage;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Most a direct path is given for files; its own delay and loss usually decide sooner.
const DIRECT_KBPS: u64 = 120_000;

/// What files and the screen stream may use together of a relay whose grant is not known.
const RELAY_KBPS: u64 = 20_000;

/// Largest grant given to a single session (the top relay ticket). A relay used without a ticket
/// reports its whole capacity instead, 200 Mbps unless configured, which all its sessions share.
const LARGEST_SESSION_GRANT_KBPS: u32 = 100_000;

/// Most handed to the connection at once. A whole 256 KiB chunk would leave as one burst that
/// fills the queue the screen stream shares, whatever the average rate.
const BURST_BYTES: usize = 16 * 1024;

/// How long a transfer that slowed down is shown as giving way.
const GAVE_WAY_SHOWN: Duration = Duration::from_secs(2);

/// How fast the user lets files go out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", content = "kbps", rename_all = "snake_case")]
pub enum TransferSpeed {
    /// What the path has left.
    #[default]
    Auto,
    /// The same, but never more than this.
    CapKbps(u64),
    /// As much as the path is given, whatever it does to the screen stream.
    Unlimited,
}

/// How files are going out, for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendPace {
    /// Rate allowed to all files being sent together; zero when there are none.
    pub kbps: u64,
    /// A file slowed down a moment ago because the path pushed back.
    pub giving_way: bool,
}

/// What the files sent in one session need to know about it, kept current by the session loop
/// while they run on their own tasks.
pub struct BulkLink {
    quic: Option<QuicPeerSession>,
    /// See [`relay_budget_kbps`]; zero on a direct path.
    relay_kbps: AtomicU64,
    video_kbps: AtomicU32,
    speed: Arc<RwLock<TransferSpeed>>,
    sending: AtomicU32,
    receiving: AtomicU32,
    allowed_kbps: AtomicU64,
    gave_way_at: Mutex<Option<Instant>>,
}

impl BulkLink {
    pub fn new(
        quic: Option<QuicPeerSession>,
        path: &P2pTransportPath,
        video_kbps: u32,
        speed: Arc<RwLock<TransferSpeed>>,
    ) -> Self {
        let link = Self {
            quic,
            relay_kbps: AtomicU64::new(0),
            video_kbps: AtomicU32::new(video_kbps),
            speed,
            sending: AtomicU32::new(0),
            receiving: AtomicU32::new(0),
            allowed_kbps: AtomicU64::new(0),
            gave_way_at: Mutex::new(None),
        };
        link.set_path(path);
        link
    }

    /// A relayed session can move to a direct path at any time, also during a transfer.
    pub fn set_path(&self, path: &P2pTransportPath) {
        let kbps = match path {
            P2pTransportPath::BlindRelay { granted_kbps, .. } => relay_budget_kbps(*granted_kbps),
            P2pTransportPath::DirectUdp(_) => 0,
        };
        self.relay_kbps.store(kbps, Ordering::Relaxed);
    }

    /// The relay's budget while the session is relayed.
    fn relay_kbps(&self) -> Option<u64> {
        Some(self.relay_kbps.load(Ordering::Relaxed)).filter(|kbps| *kbps > 0)
    }

    /// The bitrate the controller asks for; zero means that it did not ask.
    pub fn set_video_kbps(&self, kbps: u32) {
        if kbps > 0 {
            self.video_kbps.store(kbps, Ordering::Relaxed);
        }
    }

    /// Counts a file coming in until the result is dropped. A relay's grant covers both
    /// directions, so it takes its share of what files going out may use there.
    pub fn receiving(self: &Arc<Self>) -> ReceivingFile {
        self.receiving.fetch_add(1, Ordering::Relaxed);
        ReceivingFile(Arc::clone(self))
    }

    pub fn pace(&self) -> SendPace {
        SendPace {
            kbps: self.allowed_kbps.load(Ordering::Relaxed),
            giving_way: self.sending.load(Ordering::Relaxed) > 0
                && self
                    .gave_way_at
                    .lock()
                    .is_some_and(|at| at.elapsed() < GAVE_WAY_SHOWN),
        }
    }

    /// Most one file may be sent at now; the files of a session share equally.
    fn ceiling_kbps(&self, measured: bool) -> u64 {
        let relay_kbps = self.relay_kbps();
        let total = session_ceiling_kbps(
            relay_kbps,
            measured,
            u64::from(self.video_kbps.load(Ordering::Relaxed)),
            *self.speed.read(),
        );
        let mut files = self.sending.load(Ordering::Relaxed);
        if relay_kbps.is_some() {
            files += self.receiving.load(Ordering::Relaxed);
        }
        total / u64::from(files.max(1))
    }
}

/// See [`BulkLink::receiving`].
pub struct ReceivingFile(Arc<BulkLink>);

impl Drop for ReceivingFile {
    fn drop(&mut self) {
        self.0.receiving.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What files and the screen stream may use of a relay together. It drops everything above the
/// grant, video included, counting whole packets of both directions second by second, so stay a
/// sixth below.
fn relay_budget_kbps(granted_kbps: Option<u32>) -> u64 {
    session_grant_kbps(granted_kbps).map_or(RELAY_KBPS, |kbps| (u64::from(kbps) * 5 / 6).max(1))
}

/// The grant, if it was given to this session.
fn session_grant_kbps(granted_kbps: Option<u32>) -> Option<u32> {
    granted_kbps.filter(|kbps| *kbps <= LARGEST_SESSION_GRANT_KBPS)
}

/// Highest bitrate at which the screen can be encoded on a relay that granted this session a
/// rate. Error correction, packet headers and keyframes come on top, and audio needs its part.
pub fn relay_screen_kbps(path: &P2pTransportPath) -> Option<u32> {
    let P2pTransportPath::BlindRelay { granted_kbps, .. } = path else {
        return None;
    };
    session_grant_kbps(*granted_kbps)?;
    let budget = relay_budget_kbps(*granted_kbps);
    Some((budget.saturating_sub(200) * 100 / 135) as u32)
}

/// Most that all files of one session may use together. `relay_kbps` is the relay's budget, if the
/// session is relayed.
fn session_ceiling_kbps(
    relay_kbps: Option<u64>,
    measured: bool,
    video_kbps: u64,
    speed: TransferSpeed,
) -> u64 {
    let budget = relay_kbps.unwrap_or(DIRECT_KBPS);
    if speed == TransferSpeed::Unlimited {
        return budget;
    }
    let left = if relay_kbps.is_some() || !measured {
        // Nothing would tell in time that the screen is being squeezed, so set its share aside:
        // the target with headroom for keyframes, plus audio and control.
        let screen_kbps = video_kbps * 135 / 100 + 1_500;
        budget.saturating_sub(screen_kbps).max(budget / 4)
    } else {
        budget
    };
    match speed {
        TransferSpeed::CapKbps(cap) => left.min(cap),
        _ => left,
    }
}

/// Paces one file being sent.
pub struct BulkPacer {
    link: Arc<BulkLink>,
    governor: BulkRateGovernor,
    burst: BulkBurstPacer,
    kbps: u64,
}

impl BulkPacer {
    pub fn new(link: &Arc<BulkLink>) -> Self {
        link.sending.fetch_add(1, Ordering::Relaxed);
        Self {
            link: Arc::clone(link),
            governor: BulkRateGovernor::default(),
            burst: BulkBurstPacer::new(0),
            kbps: 0,
        }
    }

    /// Waits as long as the `bytes` just sent should take.
    pub async fn pace(&mut self, bytes: usize) {
        let link = &self.link;
        let sample = link
            .quic
            .as_ref()
            .filter(|_| *link.speed.read() != TransferSpeed::Unlimited)
            .map(|quic| {
                let (sent_packets, lost_packets) = quic.packet_counts();
                BulkLinkSample {
                    rtt_ms: quic.rtt().as_secs_f64() * 1000.0,
                    sent_packets,
                    lost_packets,
                }
            });
        let kbps = self.governor.next_kbps(
            Instant::now(),
            link.ceiling_kbps(sample.is_some()),
            link.relay_kbps().is_some(),
            sample,
        );
        if sample.is_some()
            && let Some(at) = self.governor.gave_way_at()
        {
            let mut shown = link.gave_way_at.lock();
            *shown = (*shown).max(Some(at));
        }
        link.allowed_kbps.fetch_add(kbps, Ordering::Relaxed);
        link.allowed_kbps.fetch_sub(self.kbps, Ordering::Relaxed);
        self.kbps = kbps;
        self.burst.set_target_kbps(kbps);
        self.burst.pace_bytes(bytes).await;
    }

    /// Writes one message to a file stream in small paced parts.
    pub async fn write_msg(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        msg: &SessionMessage,
    ) -> Result<(), String> {
        for part in encode_quic_stream_msg(msg)?.chunks(BURST_BYTES) {
            stream.write_all(part).await.map_err(|e| e.to_string())?;
            self.pace(part.len()).await;
        }
        Ok(())
    }
}

impl Drop for BulkPacer {
    fn drop(&mut self) {
        self.link.sending.fetch_sub(1, Ordering::Relaxed);
        self.link
            .allowed_kbps
            .fetch_sub(self.kbps, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ceiling_follows_the_path_the_screen_and_the_chosen_speed() {
        use TransferSpeed::{Auto, CapKbps, Unlimited};
        assert_eq!(
            session_ceiling_kbps(Some(20_000), true, 6_000, Auto),
            10_400
        );
        // Even a 4K screen at full bitrate leaves a quarter of the relay.
        assert_eq!(
            session_ceiling_kbps(Some(20_000), true, 17_000, Auto),
            5_000
        );
        assert_eq!(session_ceiling_kbps(None, true, 45_000, Auto), 120_000);
        // Without measurements (legacy UDP sessions) the screen's share is set aside.
        assert_eq!(session_ceiling_kbps(None, false, 10_000, Auto), 105_000);

        assert_eq!(
            session_ceiling_kbps(None, true, 6_000, CapKbps(20_000)),
            20_000
        );
        // A cap above what the relay has left does not raise it.
        assert_eq!(
            session_ceiling_kbps(Some(20_000), true, 6_000, CapKbps(20_000)),
            10_400
        );
        assert_eq!(
            session_ceiling_kbps(Some(20_000), false, 17_000, Unlimited),
            20_000
        );
    }

    #[test]
    fn a_relay_is_used_up_to_what_it_granted() {
        for (granted, budget) in [
            (Some(4_096), 3_413),
            (Some(24_000), 20_000),
            (Some(100_000), 83_333),
            // The capacity of a whole relay node says nothing about this session.
            (Some(200_000), 20_000),
            (None, 20_000),
            // Zero would be taken for a direct path.
            (Some(0), 1),
        ] {
            assert_eq!(relay_budget_kbps(granted), budget, "{granted:?}");
        }
    }

    #[test]
    fn the_screen_fits_into_the_grant() {
        let relay = |granted_kbps| P2pTransportPath::BlindRelay {
            relay_addr: "127.0.0.1:1".parse().unwrap(),
            session_tag: [0; 16],
            granted_kbps,
        };
        assert_eq!(relay_screen_kbps(&relay(Some(4_096))), Some(2_380));
        assert_eq!(relay_screen_kbps(&relay(Some(24_000))), Some(14_666));
        assert_eq!(relay_screen_kbps(&relay(Some(100))), Some(0));
        // Not a grant for this session.
        assert_eq!(relay_screen_kbps(&relay(Some(200_000))), None);
        assert_eq!(relay_screen_kbps(&relay(None)), None);
        let direct = P2pTransportPath::DirectUdp("127.0.0.1:1".parse().unwrap());
        assert_eq!(relay_screen_kbps(&direct), None);
    }

    #[tokio::test]
    async fn files_share_the_session_and_on_a_relay_both_directions_count() {
        let speed = Arc::new(RwLock::new(TransferSpeed::Auto));
        let relay = |granted_kbps| P2pTransportPath::BlindRelay {
            relay_addr: "127.0.0.1:1".parse().unwrap(),
            session_tag: [0; 16],
            granted_kbps: Some(granted_kbps),
        };
        let direct = P2pTransportPath::DirectUdp("127.0.0.1:1".parse().unwrap());
        let link = Arc::new(BulkLink::new(
            None,
            &relay(24_000),
            6_000,
            Arc::clone(&speed),
        ));
        assert_eq!(link.pace().kbps, 0);

        let mut first = BulkPacer::new(&link);
        first.pace(1).await;
        assert_eq!(link.pace().kbps, 10_400);
        let second = BulkPacer::new(&link);
        first.pace(1).await;
        assert_eq!(link.pace().kbps, 5_200);
        drop(second);
        let incoming = link.receiving();
        first.pace(1).await;
        assert_eq!(link.pace().kbps, 5_200);

        // Another relay may have granted more or less.
        link.set_path(&relay(60_000));
        first.pace(1).await;
        assert_eq!(link.pace().kbps, 20_200);

        // A direct path has its own capacity each way.
        link.set_path(&direct);
        first.pace(1).await;
        assert_eq!(link.pace().kbps, 110_400);
        drop(incoming);
        // A change of mind reaches the transfer that is running.
        *speed.write() = TransferSpeed::CapKbps(8_000);
        first.pace(1).await;
        assert_eq!(link.pace().kbps, 8_000);
        drop(first);
        assert_eq!(link.pace().kbps, 0);
    }
}
