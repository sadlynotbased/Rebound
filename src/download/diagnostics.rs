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
