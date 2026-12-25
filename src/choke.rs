//! Choking and unchoking policy.
//!
//! Peers are unchoked in two ways: the fastest uploaders to us get the regular
//! slots (tit-for-tat), and one rotating "optimistic" slot lets other peers
//! prove themselves. Connections ask [`ChokeManager::should_unchoke`] after
//! every message and send `Unchoke`/`Choke` when the answer changes.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Regular unchoke slots (in addition to the optimistic one).
///
/// The base follows the common eight-plus-optimistic pattern. On a fast
/// link with many interested peers the rechoke widens the count (see
/// [`State::rechoke`]): more unchoke slots spread our upload over more
/// peers, which buys reciprocity — and therefore download speed — from
/// more of the swarm than eight fixed slots can reach.
const REGULAR_SLOTS: usize = 8;
/// One extra regular slot per this many interested peers beyond the base.
const INTERESTED_PER_EXTRA_SLOT: usize = 16;
/// Upper bound for the widened regular slot count, so a huge swarm cannot
/// thin any single peer's upload below usefulness.
const MAX_REGULAR_SLOTS: usize = 16;
/// How often the ranking is recomputed.
const RECHOKE_INTERVAL: Duration = Duration::from_secs(10);
/// How long the optimistic slot is kept before rotating.
const OPTIMISTIC_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct PeerRecord {
    interested: bool,
    downloaded: u64,
    last_downloaded: u64,
    uploaded: u64,
    unchoked: bool,
}

struct State {
    peers: HashMap<u64, PeerRecord>,
    last_rechoke: Option<Instant>,
    optimistic: Option<u64>,
    optimistic_since: Instant,
    /// Round-robin position for picking the optimistic peer, so an unchanged
    /// ranking still rotates the slot to a different peer every interval.
    optimistic_cursor: usize,
}

impl State {
    fn rechoke(&mut self, now: Instant, slots: usize) {
        self.last_rechoke = Some(now);

        if now.duration_since(self.optimistic_since) >= OPTIMISTIC_INTERVAL
            || self
                .optimistic
                .map(|id| !self.peers.contains_key(&id))
                .unwrap_or(true)
        {
            self.optimistic = None;
        }

        // Rank interested peers by recent download rate from them.
        let mut ranking: Vec<(u64, u64)> = self
            .peers
            .iter()
            .filter(|(_, record)| record.interested)
            .map(|(id, record)| {
                (
                    *id,
                    record.downloaded.saturating_sub(record.last_downloaded),
                )
            })
            .collect();
        ranking.sort_by_key(|(_, rate)| std::cmp::Reverse(*rate));
        for record in self.peers.values_mut() {
            record.last_downloaded = record.downloaded;
        }

        // Widen the slots with the swarm: every INTERESTED_PER_EXTRA_SLOT
        // interested peers beyond the base adds one regular slot, capped so
        // no peer's share thins out. Small swarms keep the plain count, and
        // the ranking and optimistic rotation below are unchanged.
        let slots = (slots + ranking.len().saturating_sub(slots) / INTERESTED_PER_EXTRA_SLOT)
            .min(MAX_REGULAR_SLOTS);
        let mut unchoked: HashSet<u64> = ranking.iter().take(slots).map(|(id, _)| *id).collect();

        if let Some(optimistic) = self.optimistic {
            let interested = self
                .peers
                .get(&optimistic)
                .map(|record| record.interested)
                .unwrap_or(false);
            if !interested || unchoked.contains(&optimistic) {
                // No longer a candidate, or already covered by a regular
                // slot; the optimistic slot rotates next round.
                self.optimistic = None;
            } else {
                unchoked.insert(optimistic);
            }
        }
        if self.optimistic.is_none() {
            let candidates: Vec<u64> = ranking
                .iter()
                .map(|(id, _)| *id)
                .filter(|id| !unchoked.contains(id))
                .collect();
            if !candidates.is_empty() {
                // Rotate instead of always taking the first candidate: with
                // unchanged rankings the same peer would keep the slot.
                let index = self.optimistic_cursor % candidates.len();
                self.optimistic_cursor = self.optimistic_cursor.wrapping_add(1);
                let candidate = candidates[index];
                self.optimistic = Some(candidate);
                self.optimistic_since = now;
                unchoked.insert(candidate);
            }
        }

        for (id, record) in self.peers.iter_mut() {
            record.unchoked = unchoked.contains(id);
        }
    }
}

/// Shared choking decisions for all connections.
pub struct ChokeManager {
    state: Mutex<State>,
    slots: usize,
}

impl ChokeManager {
    pub fn new() -> Self {
        Self::with_slots(REGULAR_SLOTS)
    }

    pub fn with_slots(slots: usize) -> Self {
        Self {
            state: Mutex::new(State {
                peers: HashMap::new(),
                last_rechoke: None,
                optimistic: None,
                optimistic_since: Instant::now(),
                optimistic_cursor: 0,
            }),
            slots,
        }
    }

    pub fn register(&self, peer: u64) {
        self.state.lock().unwrap().peers.entry(peer).or_default();
    }

    pub fn unregister(&self, peer: u64) {
        let mut state = self.state.lock().unwrap();
        state.peers.remove(&peer);
        if state.optimistic == Some(peer) {
            state.optimistic = None;
        }
    }

    pub fn set_interested(&self, peer: u64, interested: bool) {
        let mut state = self.state.lock().unwrap();
        let mut changed = false;
        if let Some(record) = state.peers.get_mut(&peer) {
            if record.interested != interested {
                record.interested = interested;
                changed = true;
            }
        }
        if changed {
            // Rechoke promptly so an interested peer is not left waiting.
            state.last_rechoke = None;
        }
    }

    pub fn record_download(&self, peer: u64, bytes: u64) {
        if let Some(record) = self.state.lock().unwrap().peers.get_mut(&peer) {
            record.downloaded += bytes;
        }
    }

    pub fn record_upload(&self, peer: u64, bytes: u64) {
        if let Some(record) = self.state.lock().unwrap().peers.get_mut(&peer) {
            record.uploaded += bytes;
        }
    }

    /// Whether the peer should be unchoked right now.
    pub fn should_unchoke(&self, peer: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        let due = state
            .last_rechoke
            .map(|last| now.duration_since(last) >= RECHOKE_INTERVAL)
            .unwrap_or(true);
        if due {
            let slots = self.slots;
            state.rechoke(now, slots);
        }
        state
            .peers
            .get(&peer)
            .map(|record| record.unchoked)
            .unwrap_or(false)
    }

    /// Total bytes uploaded across all peers.
    pub fn uploaded(&self) -> u64 {
        self.state
            .lock()
            .unwrap()
            .peers
            .values()
            .map(|record| record.uploaded)
            .sum()
    }
}

impl Default for ChokeManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
