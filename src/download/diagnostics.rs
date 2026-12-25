//! Live throughput diagnostics, active only under `REB_DEBUG`.
//!
//! Each peer connection records its address, in-flight request count, claimed
//! piece count and cumulative downloaded bytes in a process-wide registry. A
//! reporter thread samples the registry every few seconds and prints per-peer
//! rates, so a slow run shows what actually limits throughput: too few
//! downloading connections, thin per-peer in-flight windows, or a long tail of
//! stalled claims. Without `REB_DEBUG` nothing is recorded and no thread runs.

use super::*;
use std::sync::OnceLock;

/// Live counters for one peer connection.
pub(super) struct ConnStat {
    pub(super) address: SocketAddr,
    pub(super) in_flight: u32,
    pub(super) pieces: usize,
    pub(super) bytes: u64,
    /// `(time, bytes)` when the rate window opened, so the reporter can show a
    /// per-peer rate over the last sample interval instead of a lifetime mean.
    pub(super) since: (Instant, u64),
}

impl ConnStat {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            in_flight: 0,
            pieces: 0,
            bytes: 0,
            since: (Instant::now(), 0),
        }
    }
}

/// Whether diagnostics are on, decided once so the per-message hooks stay a
/// single branch instead of an environment lookup.
fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(debug_enabled)
}

fn registry() -> &'static Mutex<BTreeMap<u64, ConnStat>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<u64, ConnStat>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Register a connection with the diagnostics registry.
pub(super) fn note_connection(connection: u64, address: SocketAddr) {
    if !enabled() {
        return;
    }
    registry()
        .lock()
        .unwrap()
        .insert(connection, ConnStat::new(address));
}

/// Drop a connection from the diagnostics registry.
pub(super) fn forget_connection(connection: u64) {
    if !enabled() {
        return;
    }
    registry().lock().unwrap().remove(&connection);
}

/// Refresh one connection's counters (called per message, so keep it cheap).
pub(super) fn note_activity(connection: u64, in_flight: u32, pieces: usize, bytes: u64) {
    if !enabled() {
        return;
    }
    if let Some(stat) = registry().lock().unwrap().get_mut(&connection) {
        apply(stat, in_flight, pieces, bytes);
    }
}

/// Write fresh counters into one connection's stat.
fn apply(stat: &mut ConnStat, in_flight: u32, pieces: usize, bytes: u64) {
    stat.in_flight = in_flight;
    stat.pieces = pieces;
    stat.bytes = bytes;
}

struct PeerLine {
    address: SocketAddr,
    in_flight: u32,
    pieces: usize,
    rate: f64,
}

/// Bytes per second over the connection's open rate window.
fn rate(stat: &ConnStat) -> f64 {
    let (since_at, since_bytes) = stat.since;
    let elapsed = since_at.elapsed().as_secs_f64();
    if elapsed <= 0.0 {
        return 0.0;
    }
    (stat.bytes.saturating_sub(since_bytes)) as f64 / elapsed
}

/// Sample the registry and print aggregate plus per-peer rates.
///
/// Peers are sorted slowest first, since that is where a stall hides.
fn sample(shared: &Shared, elapsed: f64) {
    let downloaded = shared
        .downloaded
        .load(Ordering::Relaxed)
        .saturating_sub(shared.initial_downloaded);
    let queue = shared.queue.lock().unwrap().len();
    let claimed = shared.claimed.lock().unwrap().len();
    let registry = registry().lock().unwrap();
    let mut total_in_flight = 0u64;
    let mut peers: Vec<PeerLine> = registry
        .values()
        .map(|stat| {
            total_in_flight += stat.in_flight as u64;
            PeerLine {
                address: stat.address,
                in_flight: stat.in_flight,
                pieces: stat.pieces,
                rate: rate(stat),
            }
        })
        .collect();
    drop(registry);
    peers.sort_by(|a, b| {
        a.rate
            .partial_cmp(&b.rate)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    ui::message(&format!(
        "  reb debug: +{elapsed:.1}s dl={:.1}MB queue={queue} claimed={claimed} conns={} in_flight={total_in_flight}",
        downloaded as f64 / 1_000_000.0,
        peers.len(),
    ));
    for line in peers {
        ui::message(&format!(
            "  reb debug:   {} {:.0} KB/s in_flight={} pieces={}",
            line.address,
            line.rate / 1_000.0,
            line.in_flight,
            line.pieces,
        ));
    }
}

/// Open a fresh rate window for every connection.
fn rotate_window() {
    let now = Instant::now();
    for stat in registry().lock().unwrap().values_mut() {
        stat.since = (now, stat.bytes);
    }
}

/// Run the reporter until the download finishes.
pub(super) fn run_reporter(shared: Arc<Shared>) {
    if !enabled() {
        return;
    }
    while !shared.finished.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(3));
        if shared.finished.load(Ordering::Relaxed) {
            break;
        }
        // Sample the window the last rotation opened, then open a new one.
        let elapsed = shared.started.elapsed().as_secs_f64();
        sample(&shared, elapsed);
        rotate_window();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_are_applied_to_a_stat() {
        let mut stat = ConnStat::new("127.0.0.1:2".parse().unwrap());
        assert_eq!(stat.in_flight, 0);
        assert_eq!(stat.pieces, 0);
        assert_eq!(stat.bytes, 0);
        apply(&mut stat, 7, 3, 4096);
        assert_eq!(stat.in_flight, 7);
        assert_eq!(stat.pieces, 3);
        assert_eq!(stat.bytes, 4096);
    }

    #[test]
    fn the_rate_covers_the_window_since_the_last_sample() {
        let stat = ConnStat {
            address: "127.0.0.1:3".parse().unwrap(),
            in_flight: 0,
            pieces: 0,
            bytes: 1000,
            since: (Instant::now() - Duration::from_millis(500), 0),
        };
        // 1000 bytes over 500 ms is 2000 B/s, within a wide tolerance.
        let bytes_per_second = rate(&stat);
        assert!(bytes_per_second > 100.0 && bytes_per_second < 4000.0);
        // No progress since the window opened reports zero.
        let idle = ConnStat {
            address: "127.0.0.1:3".parse().unwrap(),
            in_flight: 0,
            pieces: 0,
            bytes: 1000,
            since: (Instant::now() - Duration::from_millis(500), 1000),
        };
        assert_eq!(rate(&idle), 0.0);
    }

    #[test]
    fn rotation_moves_the_window_forward() {
        let mut stat = ConnStat {
            address: "127.0.0.1:4".parse().unwrap(),
            in_flight: 0,
            pieces: 0,
            bytes: 5000,
            since: (Instant::now() - Duration::from_secs(2), 0),
        };
        rotate_window_for_test(&mut stat);
        assert_eq!(stat.since.1, 5000);
        assert!(stat.since.0.elapsed().as_secs_f64() < 1.0);
    }

    /// Like [`rotate_window`], but on a caller-owned stat so the test does not
    /// depend on registry contents left by other tests.
    fn rotate_window_for_test(stat: &mut ConnStat) {
        let now = Instant::now();
        stat.since = (now, stat.bytes);
    }
}
