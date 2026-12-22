use super::*;
use std::sync::OnceLock;

/// Maximum tracker URLs kept per torrent.
const MAX_TRACKERS: usize = 64;
/// Longest tracker URL accepted from a peer.
const MAX_TRACKER_URL_LEN: usize = 512;
/// Minimum delay between tracker exchange messages to one peer (BEP 28).
pub(super) const TEX_INTERVAL: Duration = Duration::from_secs(120);

/// Trackers learned from peers over BEP 28, shared by every connection.
///
/// Keyed by info hash so concurrent torrents keep separate lists; each list is
/// bounded and free of duplicates.
#[derive(Default)]
pub(super) struct TrackerBook {
    trackers: BTreeMap<[u8; 20], BTreeSet<String>>,
}

impl TrackerBook {
    /// Keep a peer-supplied tracker, returning whether it was new.
    pub(super) fn add(&mut self, info_hash: [u8; 20], url: &str) -> bool {
        if !is_supported_tracker(url) {
            return false;
        }
        let list = self.trackers.entry(info_hash).or_default();
        if list.len() >= MAX_TRACKERS || list.contains(url) {
            return false;
        }
        list.insert(url.to_string())
    }
}

/// The process-wide tracker book, so one connection shares what another
/// learned.
pub(super) fn tracker_book() -> &'static Mutex<TrackerBook> {
    static BOOK: OnceLock<Mutex<TrackerBook>> = OnceLock::new();
    BOOK.get_or_init(|| Mutex::new(TrackerBook::default()))
}

/// Trackers learned from peers for one torrent, in a stable order.
pub(super) fn learned_trackers(info_hash: &[u8; 20]) -> Vec<String> {
    tracker_book()
        .lock()
        .unwrap()
        .trackers
        .get(info_hash)
        .map(|list| list.iter().cloned().collect())
        .unwrap_or_default()
}

/// Whether a peer-supplied URL is a tracker we could announce to.
///
/// Only the schemes the client supports are kept, and the URL must be short
/// and free of control characters so a peer cannot bloat our state.
fn is_supported_tracker(url: &str) -> bool {
    if url.is_empty() || url.len() > MAX_TRACKER_URL_LEN || url.chars().any(char::is_control) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    !rest.is_empty()
        && matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "udp"
        )
}

/// Send trackers this peer has not seen yet (BEP 28).
///
/// With `full` everything we know is sent, as the spec requires for the first
/// message when the peers' tracker-list hashes differ. Otherwise the message is
/// skipped until `last` is at least [`TEX_INTERVAL`] old. An empty message is
/// never sent.
pub(super) fn send_tracker_updates(
    stream: &mut PeerStream,
    id: u8,
    info_hash: &[u8; 20],
    sent: &mut BTreeSet<String>,
    last: &mut Instant,
    full: bool,
) -> io::Result<()> {
    if !full && last.elapsed() < TEX_INTERVAL {
        return Ok(());
    }
    let added: Vec<String> = learned_trackers(info_hash)
        .into_iter()
        .filter(|url| !sent.contains(url))
        .collect();
    if added.is_empty() {
        *last = Instant::now();
        return Ok(());
    }
    wire::write_message(
        stream,
        &wire::Message::Extended {
            id,
            payload: extension::encode_tracker_exchange(&added),
        },
    )?;
    sent.extend(added);
    *last = Instant::now();
    Ok(())
}
