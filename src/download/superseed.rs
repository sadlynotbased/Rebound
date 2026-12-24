use super::*;

/// One peer's superseeding state.
pub(super) struct SuperSeedPeer {
    /// Pieces the peer has announced.
    pub(super) have: Bitfield,
    /// Pieces this peer has been told about; a piece is never repeated.
    pub(super) revealed: BTreeSet<u32>,
    /// The latest revealed piece, kept until the peer announces it.
    pub(super) in_flight: Option<u32>,
    /// Bytes uploaded for each revealed piece, so repeats can be rejected.
    pub(super) served: BTreeMap<u32, u64>,
}

impl SuperSeedPeer {
    pub(super) fn new(num_pieces: usize) -> Self {
        Self {
            have: Bitfield::new(num_pieces),
            revealed: BTreeSet::new(),
            in_flight: None,
            served: BTreeMap::new(),
        }
    }
}

/// BEP 16 superseeding bookkeeping.
///
/// A super seed masquerades as a peer with no data and hands each peer one
/// piece at a time. It prefers a piece no peer has been given yet, so the
/// seed's upload bandwidth spreads new data instead of serving duplicates. A
/// peer gets nothing new until it announces the piece it was given; a
/// disconnecting peer releases its in-flight slot.
///
/// Once every piece is known to be held by some peer, superseeding is
/// complete and the seed advertises and serves everything normally again.
pub(super) struct SuperSeed {
    /// Pieces the seed can hand out (the ones on disk).
    pub(super) available: Bitfield,
    /// Pieces at least one peer has announced.
    pub(super) seen: Bitfield,
    /// Pieces already revealed to some peer.
    pub(super) handed: Bitfield,
    /// Per-connection state, keyed by the choke manager's connection id.
    pub(super) peers: BTreeMap<u64, SuperSeedPeer>,
}

impl SuperSeed {
    pub(super) fn new(available: Bitfield) -> Self {
        let num_pieces = available.len();
        Self {
            available,
            seen: Bitfield::new(num_pieces),
            handed: Bitfield::new(num_pieces),
            peers: BTreeMap::new(),
        }
    }

    /// Whether every available piece is known to be held by some peer.
    pub(super) fn is_complete(&self) -> bool {
        (0..self.available.len()).all(|index| !self.available.get(index) || self.seen.get(index))
    }

    /// Pieces a peer is told about when it connects.
    ///
    /// While superseeding this is nothing: the seed hides its data. Once the
    /// swarm holds every piece the seed behaves like a normal seed.
    pub(super) fn advertise(&self) -> Bitfield {
        if self.is_complete() {
            self.available.clone()
        } else {
            Bitfield::new(self.available.len())
        }
    }

    /// Start tracking a connection.
    pub(super) fn register(&mut self, peer: u64) {
        let num_pieces = self.available.len();
        self.peers
            .entry(peer)
            .or_insert_with(|| SuperSeedPeer::new(num_pieces));
    }

    /// Stop tracking a connection, releasing its in-flight piece.
    pub(super) fn remove(&mut self, peer: u64) {
        self.peers.remove(&peer);
    }

    /// Record a peer's full bitfield.
    pub(super) fn note_bitfield(&mut self, peer: u64, have: &Bitfield) {
        self.register(peer);
        for index in 0..self.seen.len() {
            if have.get(index) {
                self.seen.set(index);
            }
        }
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.have = have.clone();
        }
    }

    /// Record one piece a peer announced.
    pub(super) fn note_have(&mut self, peer: u64, index: u32) {
        let index = index as usize;
        if index >= self.available.len() {
            return;
        }
        self.register(peer);
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.have.set(index);
        }
        self.seen.set(index);
    }

    /// Record that a peer announced every piece (`have all`).
    pub(super) fn note_have_all(&mut self, peer: u64) {
        let num_pieces = self.available.len();
        self.register(peer);
        if let Some(entry) = self.peers.get_mut(&peer) {
            for index in 0..num_pieces {
                entry.have.set(index);
            }
        }
        for index in 0..num_pieces {
            self.seen.set(index);
        }
    }

    /// Record that a peer dropped a piece (`lt_donthave`).
    ///
    /// `seen` is not cleared: a piece that reached the swarm once has already
    /// been distributed, so there is no point in handing it out again.
    pub(super) fn note_missing(&mut self, peer: u64, index: u32) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.have.clear(index as usize);
        }
    }

    /// Pick the next piece to reveal to `peer`, if it may have one.
    ///
    /// A peer only gets a new piece after it announced the previous one, so
    /// at most one hidden piece is in flight per peer.
    pub(super) fn reveal(&mut self, peer: u64) -> Option<u32> {
        let complete = self.is_complete();
        let in_flight = self.peers.get(&peer)?.in_flight;
        if let Some(piece) = in_flight {
            if !self.seen.get(piece as usize) {
                return None;
            }
            if let Some(entry) = self.peers.get_mut(&peer) {
                entry.in_flight = None;
            }
        }

        let entry = self.peers.get(&peer)?;
        let fresh = |index: usize, seed: &Self, entry: &SuperSeedPeer| {
            seed.available.get(index) && !seed.handed.get(index) && !entry.have.get(index)
        };
        let choice = if complete {
            // Nothing is hidden any more; pass out what the peer still lacks.
            // Only pieces we actually hold may be announced: a completion
            // check that ignores `available` would send Have for missing
            // pieces and stall the peer.
            (0..self.available.len()).find(|&index| {
                self.available.get(index)
                    && !entry.have.get(index)
                    && !entry.revealed.contains(&(index as u32))
            })
        } else {
            // Prefer a piece nobody has been given yet, then fall back to any
            // piece this peer lacks and was not already told about.
            (0..self.available.len())
                .find(|&index| fresh(index, self, entry))
                .or_else(|| {
                    (0..self.available.len()).find(|&index| {
                        self.available.get(index)
                            && !entry.have.get(index)
                            && !entry.revealed.contains(&(index as u32))
                    })
                })
        }?;

        let piece = choice as u32;
        self.handed.set(choice);
        let entry = self.peers.get_mut(&peer)?;
        entry.revealed.insert(piece);
        entry.in_flight = Some(piece);
        Some(piece)
    }

    /// Whether `peer` may download piece `index`.
    ///
    /// Only revealed pieces are served, and a revealed piece is cut off once
    /// its whole length has been uploaded so a peer cannot fetch it twice.
    /// Outside superseeding (once complete) anything goes.
    pub(super) fn permits(&self, peer: u64, index: u32, piece_length: u64) -> bool {
        if self.is_complete() {
            return true;
        }
        let Some(entry) = self.peers.get(&peer) else {
            return false;
        };
        entry.revealed.contains(&index)
            && entry.served.get(&index).copied().unwrap_or(0) < piece_length
    }

    /// Record bytes uploaded for a revealed piece.
    pub(super) fn served(&mut self, peer: u64, index: u32, length: u32) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            let total = entry.served.entry(index).or_insert(0);
            *total = total.saturating_add(length as u64);
        }
    }
}
