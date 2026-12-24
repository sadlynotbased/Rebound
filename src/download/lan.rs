use super::*;

/// Listen for local peers for a short window (BEP 14).
pub(super) fn discover_lsd(info_hash: [u8; 20], port: u16) -> Vec<SocketAddr> {
    let Ok(lsd) = lsd::Lsd::bind() else {
        return Vec::new();
    };
    if lsd.announce(info_hash, port).is_err() {
        return Vec::new();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut peers = Vec::new();
    while Instant::now() < deadline {
        match lsd.recv_for(&info_hash) {
            Ok(Some(peer)) => peers.push(peer),
            Ok(None) => {}
            Err(_) => break,
        }
    }
    peers
}

/// How long each LAN discovery mechanism may listen.
pub(super) const LAN_DISCOVERY_WINDOW: Duration = Duration::from_secs(2);

/// Peers and tracker URLs found on the local network.
#[derive(Debug, Default)]
pub(super) struct LanDiscovery {
    /// Peer addresses from zeroconf (BEP 26).
    pub(super) peers: Vec<SocketAddr>,
    /// Announce URLs of local trackers (BEP 22).
    pub(super) trackers: Vec<String>,
}

/// Run zeroconf and local tracker discovery (BEP 26, BEP 22).
///
/// Both mDNS mechanisms bind port 5353, so they run one after the other. Every
/// failure is swallowed: LAN discovery is a bonus and must never abort a
/// download.
pub(super) fn discover_lan(info_hash: [u8; 20], port: u16) -> LanDiscovery {
    LanDiscovery {
        peers: discover_zeroconf(info_hash, port),
        trackers: discover_local_trackers(),
    }
}

/// Advertise `info_hash` on `port` and browse for its peers with mDNS.
///
/// Returns an empty list when multicast is unavailable or the socket cannot be
/// bound (for example because a system mDNS daemon owns port 5353).
pub(super) fn discover_zeroconf(info_hash: [u8; 20], port: u16) -> Vec<SocketAddr> {
    let Ok(mut zeroconf) = zeroconf::Zeroconf::bind() else {
        return Vec::new();
    };
    if zeroconf.advertise(&info_hash, port).is_err() {
        return Vec::new();
    }
    let peers = zeroconf
        .discover(&info_hash, LAN_DISCOVERY_WINDOW)
        .unwrap_or_default();
    let _ = zeroconf.withdraw(&info_hash);
    peers
        .into_iter()
        .flat_map(|peer| peer.socket_addrs().collect::<Vec<_>>())
        .collect()
}

/// Browse briefly for local trackers and return their announce URLs.
///
/// An empty list means no tracker answered or multicast is unavailable, in
/// which case the caller simply keeps its regular trackers.
pub(super) fn discover_local_trackers() -> Vec<String> {
    let Ok(local) = local_tracker::LocalTracker::bind() else {
        return Vec::new();
    };
    match local.discover(LAN_DISCOVERY_WINDOW) {
        Ok(found) => found
            .iter()
            .map(local_tracker::Tracker::announce_url)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Clamp a requested peer count to the resource budget.
pub(super) fn peer_limit(requested: usize, budget: usize) -> usize {
    let limit = if requested == 0 {
        budget
    } else {
        requested.min(budget)
    };
    limit.max(1)
}

/// Turn a torrent name into a single safe path component.
pub(super) fn safe_default_name(name: &str, info_hash: &[u8; 20]) -> String {
    let cleaned: String = name
        .chars()
        .map(|character| {
            if matches!(character, '/' | '\\' | '\0') {
                '_'
            } else {
                character
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    // A Windows drive/UNC prefix (like `C:evil`) would make the joined output
    // path escape its root, so fall back to the info hash instead.
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || has_platform_prefix(trimmed) {
        util::hex_encode(info_hash)
    } else {
        trimmed.to_string()
    }
}

/// Whether `text` parses as a drive/UNC prefix or a root directory.
fn has_platform_prefix(text: &str) -> bool {
    matches!(
        Path::new(text).components().next(),
        Some(std::path::Component::Prefix(_) | std::path::Component::RootDir)
    )
}
