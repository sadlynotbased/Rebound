use super::*;
use std::sync::OnceLock;

/// A bitfield with every piece set, for torrents that store all their files.
pub(super) fn all_pieces(len: usize) -> Bitfield {
    let mut bitfield = Bitfield::new(len);
    for index in 0..len {
        bitfield.set(index);
    }
    bitfield
}

/// Progress tracker for one claimed piece.
///
/// A claim is duplicable when the piece goes silent ([`claim::STALE_PIECE`])
/// or when its recent progress is too slow: a holder that trickles one block
/// every few seconds keeps a plain timestamp fresh forever, which is exactly
/// how the end of a download crawls while dozens of idle connections sit
/// blocked from helping. The block counter is a sliding window: enough blocks
/// restart the window, so a steadily delivering holder never looks stale.
#[derive(Clone, Copy)]
pub(super) struct ClaimTrack {
    /// Last time any block for the piece arrived (the plain staleness test).
    pub(super) last_block: Instant,
    /// When the current rate window opened.
    pub(super) window: Instant,
    /// Blocks received since `window` opened.
    pub(super) blocks: u32,
}

impl ClaimTrack {
    pub(super) fn fresh() -> Self {
        Self {
            last_block: Instant::now(),
            window: Instant::now(),
            blocks: 0,
        }
    }
}

/// Duplicate-admission state of one claimed piece.
///
/// Endgame recovery duplicates the pieces of slow or silent holders, but
/// without a bound every idle connection can pile onto the same piece and
/// spend download slots (and the holders' upload) on copies that will never
/// be kept. `downloaders` counts the claims admitted for the piece and
/// [`claim::MAX_PIECE_DOWNLOADERS`] caps it: the claim paths pass over a
/// piece at the cap while any other piece is claimable, and the count
/// opens again when a downloader gives the piece up
/// ([`Shared::requeue`]) or the piece completes.
#[derive(Clone, Copy)]
pub(super) struct DupTrack {
    /// Downloaders admitted for the piece so far (see
    /// [`claim::DUP_LIFETIME`] for how stale entries are re-based).
    pub(super) downloaders: u32,
    /// When the last duplicate admission happened; also the reference point
    /// for expiring the count.
    pub(super) dup_at: Instant,
}

/// The download identity used by the process-wide maps ([`completion_slots`],
/// the verify-failure counter): the `Shared` address. Every `Arc` clone of
/// one download shares it, and distinct downloads never share an address
/// while both are alive.
pub(super) fn shared_key(shared: &Shared) -> usize {
    shared as *const Shared as usize
}

/// The duplicate-admission map key for one claimed piece of one download.
///
/// Besides the [`shared_key`], the key carries the download's `started`
/// time: addresses are recycled across downloads, and a leftover entry of a
/// finished download at the same address must never gate a new download's
/// pieces. `started` distinguishes the incarnations, so admission state is
/// exact without any cleanup pass.
pub(super) fn claim_key(shared: &Shared, piece: u32) -> (usize, Instant, u32) {
    (shared_key(shared), shared.started, piece)
}

/// The duplicate-admission map, keyed by [`claim_key`].
type DupClaims = BTreeMap<(usize, Instant, u32), DupTrack>;

/// Duplicate-admission state of the pieces each download has claimed, keyed
/// by [`claim_key`].
///
/// Keyed per download like [`completion_slots`], so `Shared` keeps its
/// layout for its other users (tests construct it literally). Touched once
/// per claim, per requeue and per completion — nothing next to the
/// per-block path.
pub(super) fn dup_claims() -> &'static Mutex<DupClaims> {
    static CLAIMS: OnceLock<Mutex<DupClaims>> = OnceLock::new();
    CLAIMS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Pieces that failed hash verification per download, keyed by
/// [`shared_key`].
///
/// The supervisor (`workers.rs`) reads the counter to tell a corrupt loop
/// apart (blocks keep arriving, pieces never complete) from an ordinary
/// slow download, and gives up or refreshes sooner than the idle timeout.
/// Leftover counts of a recycled address are absorbed: the supervisor arms
/// its observation with the count the download already carries.
fn verify_failure_counts() -> &'static Mutex<BTreeMap<usize, u64>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<usize, u64>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
pub(super) struct Shared {
    pub(super) info_hash: [u8; 20],
    /// BEP 27: only tracker-provided peers are allowed, so PEX and DHT are off.
    pub(super) private: bool,
    /// Full BEP 52 hash, when this is a pure v2 torrent.
    pub(super) info_hash_v2: Option<[u8; 32]>,
    /// Whether the v2 handshake and v2 piece verification apply.
    pub(super) v2_only: bool,
    /// BEP 52 piece mapping, empty unless `v2_only`.
    pub(super) v2_pieces: Vec<Option<V2Piece>>,
    /// BEP 52 piece layers from the torrent file, keyed by file root.
    pub(super) v2_layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    /// Piece hashes recorded during a v2 download for the final root check.
    pub(super) v2_leaves: Option<Mutex<Vec<Option<[u8; 32]>>>>,
    pub(super) pieces: Vec<[u8; 20]>,
    /// Whether `pieces` has an entry for every piece. When false (a Merkle
    /// torrent known only by its root hash) pieces are accepted provisionally
    /// and the root is checked at the end.
    pub(super) has_piece_hashes: bool,
    /// BEP 30 Merkle root, checked when the download completes if piece
    /// layers were unavailable.
    pub(super) merkle_root: Option<[u8; 20]>,
    /// Known SHA-1 piece hashes for a Merkle torrent without a full hash list.
    ///
    /// Filled from the torrent when it supplies hashes and from each piece's
    /// SHA-1 as it completes; a `None` slot is simply not known yet. Uploads
    /// use it to build BEP 30 paths without ever waiting for a missing hash,
    /// and the final root check uses it when the download finishes.
    pub(super) merkle_leaves: Option<Mutex<Vec<Option<[u8; 20]>>>>,
    pub(super) piece_length: u64,
    pub(super) total_length: u64,
    pub(super) num_pieces: usize,
    /// Pieces covered by selected real files; the rest is padding, unselected
    /// files, or both.
    pub(super) wanted: Bitfield,
    pub(super) have: Mutex<Bitfield>,
    /// Pieces whose whole byte range is stored (or is padding), so they may
    /// be advertised and served. A piece spanning a selected and an
    /// unselected file is in `have` but not here: its unselected bytes were
    /// never written.
    pub(super) servable: Bitfield,
    pub(super) availability: Mutex<Vec<u32>>,
    pub(super) queue: Mutex<VecDeque<u32>>,
    /// Pieces a connection claimed, keyed by the piece's progress tracker.
    /// Endgame recovery (`claim.rs`) duplicates a claimed piece nobody has
    /// heard from in a while, so a stalled connection cannot hold the tail of
    /// the download hostage. Entries are only inserted or refreshed and
    /// removed when the piece completes, so a connection that dies can never
    /// leak a claim and stall the download.
    pub(super) claimed: Mutex<BTreeMap<u32, ClaimTrack>>,
    pub(super) storage: Mutex<Storage>,
    pub(super) downloaded: AtomicU64,
    pub(super) initial_downloaded: u64,
    pub(super) started: Instant,
    pub(super) speed: Mutex<SpeedMeter>,
    pub(super) remaining: AtomicUsize,
    pub(super) finished: AtomicBool,
    pub(super) last_report: Mutex<Instant>,
    pub(super) last_progress: Mutex<Instant>,
    /// BEP 16 superseeding state, present only while seeding in that mode.
    pub(super) super_seed: Option<Mutex<SuperSeed>>,
}

/// Slots of the pieces that currently have a disk write in progress, keyed
/// by `(download, piece)`.
///
/// Keyed by the download's `Shared` address, so concurrent downloads of
/// different torrents never interact. This lives outside `Shared` so the
/// struct's layout stays untouched for its other users; it is touched once
/// per completed piece, which is nothing next to the write it serialises.
fn completion_slots() -> &'static Mutex<BTreeSet<(usize, u32)>> {
    static SLOTS: OnceLock<Mutex<BTreeSet<(usize, u32)>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// Signalled whenever a write slot is released.
fn completion_signal() -> &'static Condvar {
    static SIGNAL: OnceLock<Condvar> = OnceLock::new();
    SIGNAL.get_or_init(Condvar::new)
}

/// Reserve the write slot for `piece`, waiting while an earlier writer of
/// the same piece is still going.
fn reserve_write_slot(shared: &Shared, piece: u32) -> WriteSlot {
    // The download identity is the `Shared` address; every Arc clone of one
    // download shares it, and distinct downloads never share an address
    // while both are alive.
    let key = (shared as *const Shared as usize, piece);
    let mut slots = completion_slots().lock().unwrap();
    while !slots.insert(key) {
        slots = completion_signal().wait(slots).unwrap();
    }
    WriteSlot { key }
}

/// RAII guard for a reserved write slot.
///
/// The slot is released when the completion ends — success, storage error or
/// panic — so a slot can never be left behind to deadlock a later duplicate
/// of the same piece.
struct WriteSlot {
    key: (usize, u32),
}

impl Drop for WriteSlot {
    fn drop(&mut self) {
        let mut slots = completion_slots().lock().unwrap();
        if slots.remove(&self.key) {
            completion_signal().notify_all();
        }
    }
}

/// Memo of the leaf hashes `verify_piece` computed for the piece it most
/// recently verified, keyed by the `Shared` instance: `complete_piece`
/// would otherwise hash the same bytes again for the Merkle-leaf records.
///
/// A single slot, because a connection verifies and completes its pieces
/// back to back; a concurrent verify from another connection simply
/// overwrites it, and `complete_piece` falls back to computing the hashes
/// itself, which is always correct.
type VerifiedHashMemo = Option<(usize, u32, Option<[u8; 20]>, Option<[u8; 32]>)>;

fn verified_hash_memo() -> &'static Mutex<VerifiedHashMemo> {
    static MEMO: OnceLock<Mutex<VerifiedHashMemo>> = OnceLock::new();
    MEMO.get_or_init(|| Mutex::new(None))
}

fn memo_matches(
    memo: &VerifiedHashMemo,
    shared: &Shared,
    piece: u32,
) -> (Option<[u8; 20]>, Option<[u8; 32]>) {
    match memo {
        Some((address, memo_piece, sha_leaf, v2_leaf))
            if *address == shared as *const Shared as usize && *memo_piece == piece =>
        {
            (*sha_leaf, *v2_leaf)
        }
        _ => (None, None),
    }
}

impl Shared {
    pub(super) fn piece_len(&self, index: u32) -> u64 {
        let start = index as u64 * self.piece_length;
        self.total_length
            .saturating_sub(start)
            .min(self.piece_length)
    }

    /// Check a finished piece against its hash.
    ///
    /// Pure v2 torrents are checked against the BEP 52 file Merkle tree: when
    /// the `.torrent` supplied piece layers the hash is compared immediately,
    /// otherwise (magnet metadata) it is recorded for the final root check and
    /// the piece is accepted provisionally. Without per-piece hashes (a Merkle
    /// torrent from a magnet link) the v1 SHA-1 is accepted provisionally and
    /// recorded for the final root check, then confirmed at completion.
    ///
    /// Failures are counted (see [`Shared::verify_failures`]) so the
    /// supervisor can tell a corrupt loop — blocks keep arriving, pieces
    /// never complete — from an ordinary slow download.
    pub(super) fn verify_piece(&self, index: u32, data: &[u8]) -> bool {
        let (valid, sha_leaf, v2_leaf) = self.piece_matches_hash(index, data);
        if !valid {
            self.note_verify_failure();
            return false;
        }
        // Hand the freshly computed hashes to [`complete_piece`](Self::complete_piece):
        // its Merkle-leaf bookkeeping hashes the same bytes again, which for
        // big pieces costs a whole second pass over the torrent.
        let memo = verified_hash_memo();
        *memo.lock().unwrap() = Some((self as *const Shared as usize, index, sha_leaf, v2_leaf));
        valid
    }

    /// The hash check behind [`verify_piece`](Self::verify_piece), without
    /// the failure accounting. Returns the computed leaf hashes so the
    /// completion bookkeeping never has to hash the same bytes twice.
    fn piece_matches_hash(
        &self,
        index: u32,
        data: &[u8],
    ) -> (bool, Option<[u8; 20]>, Option<[u8; 32]>) {
        let entry = self.v2_pieces.get(index as usize).and_then(Option::as_ref);
        let mut v2_leaf = None;
        if let Some(entry) = entry {
            let computed = entry.compute(data);
            // Cross-validate against the v2 tree whenever a piece hash is
            // known, for hybrid torrents as well as pure v2 ones.
            if let Some(expected) = entry.expected(&self.v2_layers) {
                if expected != computed {
                    return (false, None, None);
                }
            }
            v2_leaf = Some(computed);
            if self.v2_only {
                return (true, None, v2_leaf);
            }
        }
        let data_hash = sha1::sha1(data);
        if self.has_piece_hashes {
            let valid = self.pieces.get(index as usize) == Some(&data_hash);
            return (valid, Some(data_hash), v2_leaf);
        }
        // Record provisionally for the final root check; `complete_piece`
        // replaces this with the kept copy's hash. Never overwrite a hash
        // already recorded, so a late endgame duplicate cannot spoil it.
        if let Some(leaves) = &self.merkle_leaves {
            if let Some(slot) = leaves.lock().unwrap().get_mut(index as usize) {
                if slot.is_none() {
                    *slot = Some(data_hash);
                }
            }
        }
        (true, Some(data_hash), v2_leaf)
    }

    /// BEP 30 hash list for `piece` built from the hashes known so far.
    ///
    /// Uses the torrent's full SHA-1 list when it has one, otherwise the piece
    /// hashes recorded as pieces completed. `None` means a needed uncle is
    /// still missing, so the caller sends a plain piece instead of blocking.
    pub(super) fn merkle_path(&self, piece: usize) -> Option<Vec<(usize, [u8; 20])>> {
        if self.has_piece_hashes {
            return TorrentInfo::merkle_path(&self.pieces, piece);
        }
        let leaves = self.merkle_leaves.as_ref()?.lock().unwrap();
        TorrentInfo::merkle_path_known(&leaves, piece)
    }

    /// The BEP 52 piece entry when a peer proof is needed before accepting it.
    ///
    /// That is the case for a v2 download without piece layers for this file:
    /// [`verify_piece`](Self::verify_piece) can only record the piece hash for
    /// the final root check, so the hash exchange asks the peer for a proof
    /// instead.
    pub(super) fn hash_proof_entry(&self, index: u32) -> Option<V2Piece> {
        if !self.v2_only {
            return None;
        }
        let entry = self.v2_pieces.get(index as usize)?.as_ref()?;
        entry.expected(&self.v2_layers).is_none().then_some(*entry)
    }

    /// Bytes of the torrent stream we have and can serve.
    pub(super) fn have_bytes(&self) -> u64 {
        let have = self.have.lock().unwrap();
        (0..self.num_pieces as u32)
            .filter(|&index| have.get(index as usize) && self.servable.get(index as usize))
            .map(|index| self.piece_len(index))
            .sum()
    }

    /// Bytes of wanted pieces that are still missing (the tracker `left`).
    pub(super) fn left(&self) -> u64 {
        let have = self.have.lock().unwrap();
        (0..self.num_pieces as u32)
            .filter(|&index| self.wanted.get(index as usize) && !have.get(index as usize))
            .map(|index| self.piece_len(index))
            .sum()
    }

    /// Whether a piece accepted without an immediate hash is checked later.
    pub(super) fn defers_root_check(&self) -> bool {
        self.merkle_leaves.is_some() || self.v2_leaves.is_some()
    }

    /// Whether `index` has a hash that can be checked right now.
    pub(super) fn has_immediate_hash(&self, index: u32) -> bool {
        if let Some(entry) = self.v2_pieces.get(index as usize).and_then(Option::as_ref) {
            if entry.expected(&self.v2_layers).is_some() {
                return true;
            }
        }
        self.has_piece_hashes
    }

    /// Whether we are a BEP 21 partial seed: no wanted piece is missing, but
    /// the torrent as a whole is not complete.
    pub(super) fn is_upload_only(&self) -> bool {
        let have = self.have.lock().unwrap();
        is_partial_seed(&have, &self.wanted)
    }

    /// Keep the sliding speed window fresh.
    ///
    /// The live progress bar itself is fed by the engine's monitor thread;
    /// this only records samples, throttled as before so thousands of pieces
    /// do not churn the meter.
    pub(super) fn report(&self, total: u64) {
        let now = Instant::now();
        let mut last = self.last_report.lock().unwrap();
        if now.duration_since(*last) < Duration::from_millis(250)
            && self.remaining.load(Ordering::Relaxed) != 0
        {
            return;
        }
        *last = now;
        self.speed.lock().unwrap().record(now, total);
    }

    pub(super) fn note_bitfield(&self, bytes: &[u8]) -> Option<Bitfield> {
        let bitfield = Bitfield::from_bytes(bytes, self.num_pieces).ok()?;
        let mut availability = self.availability.lock().unwrap();
        for (index, slot) in availability.iter_mut().enumerate() {
            if bitfield.get(index) {
                *slot += 1;
            }
        }
        Some(bitfield)
    }

    pub(super) fn note_have(&self, index: u32) {
        if (index as usize) < self.num_pieces {
            self.availability.lock().unwrap()[index as usize] += 1;
        }
    }

    /// Handle a peer losing a piece (`lt_donthave`).
    pub(super) fn note_missing(&self, index: u32) {
        if (index as usize) < self.num_pieces {
            let mut availability = self.availability.lock().unwrap();
            availability[index as usize] = availability[index as usize].saturating_sub(1);
        }
    }

    /// Handle a peer's `have all`: every piece is available from it.
    pub(super) fn note_have_all(&self) -> Bitfield {
        let mut bitfield = Bitfield::new(self.num_pieces);
        for index in 0..self.num_pieces {
            bitfield.set(index);
        }
        for slot in self.availability.lock().unwrap().iter_mut() {
            *slot += 1;
        }
        bitfield
    }

    /// Pieces to advertise to a new peer.
    ///
    /// Superseeding hides everything until the swarm holds every piece; a
    /// normal seed simply sends its bitfield.
    pub(super) fn advertised(&self) -> Bitfield {
        let mut advertised = match &self.super_seed {
            Some(super_seed) => super_seed.lock().unwrap().advertise(),
            None => self.have.lock().unwrap().clone(),
        };
        // Never advertise bytes we cannot serve, such as the unselected part
        // of a BEP 53 boundary piece.
        for index in 0..advertised.len() {
            if !self.servable.get(index) {
                advertised.clear(index);
            }
        }
        advertised
    }

    /// Start tracking a connection for superseeding.
    pub(super) fn register_super_peer(&self, peer: u64) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().register(peer);
        }
    }

    /// Stop tracking a connection, releasing its hidden piece.
    pub(super) fn unregister_super_peer(&self, peer: u64) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().remove(peer);
        }
    }

    pub(super) fn note_super_bitfield(&self, peer: u64, have: &Bitfield) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().note_bitfield(peer, have);
        }
    }

    pub(super) fn note_super_have(&self, peer: u64, index: u32) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().note_have(peer, index);
        }
    }

    pub(super) fn note_super_have_all(&self, peer: u64) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().note_have_all(peer);
        }
    }

    pub(super) fn note_super_missing(&self, peer: u64, index: u32) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().note_missing(peer, index);
        }
    }

    /// The next hidden piece to reveal to `peer`, if any (BEP 16).
    pub(super) fn reveal_super_piece(&self, peer: u64) -> Option<u32> {
        self.super_seed.as_ref()?.lock().unwrap().reveal(peer)
    }

    /// Whether `peer` may download piece `index` (always yes outside BEP 16).
    pub(super) fn super_permits(&self, peer: u64, index: u32) -> bool {
        match &self.super_seed {
            Some(super_seed) => {
                super_seed
                    .lock()
                    .unwrap()
                    .permits(peer, index, self.piece_len(index))
            }
            None => true,
        }
    }

    /// Record uploaded bytes for a hidden piece so repeats are rejected.
    pub(super) fn note_super_served(&self, peer: u64, index: u32, length: u32) {
        if let Some(super_seed) = &self.super_seed {
            super_seed.lock().unwrap().served(peer, index, length);
        }
    }

    /// Remember a block arrived for a claimed piece (stale-claim tracking).
    ///
    /// Completion is detected through the claim entry instead of the `have`
    /// bitfield: [`complete_piece`](Self::complete_piece) removes a piece's
    /// entry when it keeps the piece, so a missing entry means the piece is
    /// finished (or not claimed at all — only claimed pieces receive blocks,
    /// since every session job starts at
    /// [`note_claim`](Self::note_claim)). This keeps a whole mutex
    /// acquisition off the per-block path; per received block only the claim
    /// map is touched. A completed piece is still skipped, so a late endgame
    /// duplicate cannot resurrect an entry that
    /// [`complete_piece`](Self::complete_piece) removed — except within the
    /// same check-then-insert window the previous `have`-based check already
    /// had, since the check and the update were never atomic together.
    pub(super) fn note_block(&self, index: u32) {
        if (index as usize) >= self.num_pieces {
            return;
        }
        let now = Instant::now();
        let mut claimed = self.claimed.lock().unwrap();
        // No entry: the piece was completed (or is not claimed), so tracking
        // progress for it would only resurrect a stale entry.
        let Some(track) = claimed.get_mut(&index) else {
            return;
        };
        track.last_block = now;
        track.blocks += 1;
        if track.blocks >= claim::CLAIM_RATE_WINDOW_BLOCKS {
            // Enough progress: slide the rate window forward.
            track.window = now;
            track.blocks = 0;
        }
    }

    /// Refresh a piece's claim, called when the piece is claimed.
    ///
    /// A first claim (no entry yet) starts a fresh progress tracker and a
    /// fresh duplicate-admission count. A duplicate claim — the stale-claim
    /// path or an endgame duplicate — keeps the piece's existing tracker:
    /// the piece's staleness must reflect the evidence of every downloader,
    /// so a duplicate that has not heard anything cannot make a trickling
    /// holder look freshly claimed, and the window the duplicate inherits
    /// is the one the piece is actually being judged on. Spreading idle
    /// peers across stale pieces is done by the downloader cap
    /// ([`claim::MAX_PIECE_DOWNLOADERS`], enforced in `claim.rs`) instead
    /// of a timestamp reset.
    ///
    /// Each duplicate claim is one admitted downloader: the count grows by
    /// one (re-based to one when the previous admission history has
    /// expired, see [`claim::DUP_LIFETIME`]) and saturates at the cap so
    /// concurrent admissions cannot push the count past it. The cap is a
    /// bound on wasted duplicate work, not an exact roster of connections.
    pub(super) fn note_claim(&self, index: u32) {
        let fresh = {
            let mut claimed = self.claimed.lock().unwrap();
            // Merge (keep the tracker) when the piece is already claimed —
            // a duplicate must not make a stalled holder look fresh — and
            // only a genuinely new claim starts fresh evidence.
            let fresh = !claimed.contains_key(&index);
            if fresh {
                claimed.insert(index, ClaimTrack::fresh());
            }
            fresh
        };
        let now = Instant::now();
        let mut claims = dup_claims().lock().unwrap();
        match claims.get_mut(&(shared_key(self), self.started, index)) {
            Some(track) if fresh => {
                // A fresh claim is the piece's first live downloader: any
                // admission history the entry carries belongs to a download
                // that is gone (the key is an address, and addresses are
                // recycled), so it is replaced wholesale.
                *track = DupTrack {
                    downloaders: 1,
                    dup_at: now,
                };
            }
            Some(track) => {
                track.downloaders = if now.duration_since(track.dup_at) >= claim::DUP_LIFETIME {
                    1
                } else {
                    (track.downloaders + 1).min(claim::MAX_PIECE_DOWNLOADERS)
                };
                track.dup_at = now;
            }
            None => {
                claims.insert(
                    (shared_key(self), self.started, index),
                    DupTrack {
                        downloaders: 1,
                        dup_at: now,
                    },
                );
            }
        }
    }

    /// Count one piece that failed verification.
    ///
    /// Rare by definition (a failing stream is either a bad peer or a
    /// corrupt source), so the mutex here costs nothing on the hot path —
    /// only verified pieces reach it.
    fn note_verify_failure(&self) {
        *verify_failure_counts()
            .lock()
            .unwrap()
            .entry(shared_key(self))
            .or_insert(0) += 1;
    }

    /// How many pieces have failed verification in this download so far.
    ///
    /// The supervisor compares this against its observation mark to detect
    /// a verify-fail → requeue → re-claim loop, where blocks keep arriving
    /// and every connection looks alive while no piece ever completes.
    pub(super) fn verify_failures(&self) -> u64 {
        verify_failure_counts()
            .lock()
            .unwrap()
            .get(&shared_key(self))
            .copied()
            .unwrap_or(0)
    }

    /// Claimed pieces with their progress trackers, stalest first.
    pub(super) fn stale_claims(&self) -> Vec<(u32, ClaimTrack)> {
        let claimed = self.claimed.lock().unwrap();
        let mut entries: Vec<(u32, ClaimTrack)> = claimed
            .iter()
            .map(|(&piece, &track)| (piece, track))
            .collect();
        entries.sort_by_key(|&(_, track)| track.last_block);
        entries
    }

    /// Put a piece back into the download queue.
    ///
    /// Besides queueing, this frees one duplicate-admission slot: a requeue
    /// is always a downloader giving the piece up (its job stalled, was
    /// cancelled, rejected or the connection died), so the piece's
    /// downloader count must drop by one. When the last downloader leaves,
    /// the entry goes entirely and the next claim starts fresh.
    pub(super) fn requeue(&self, piece: u32) {
        if self.have.lock().unwrap().get(piece as usize) {
            return;
        }
        self.queue.lock().unwrap().push_back(piece);
        let mut claims = dup_claims().lock().unwrap();
        let key = (shared_key(self), self.started, piece);
        if let Some(track) = claims.get_mut(&key) {
            track.downloaders = track.downloaders.saturating_sub(1);
            if track.downloaders == 0 {
                claims.remove(&key);
            }
        }
    }

    pub(super) fn endgame(&self) -> bool {
        let remaining = self.remaining.load(Ordering::Relaxed);
        remaining <= 4 || remaining * 100 <= self.num_pieces
    }

    /// Forget a piece's claim: the piece completed (or a duplicate of it
    /// did), so no downloader is working on it any more. Drops both the
    /// progress tracker and the duplicate-admission entry.
    ///
    /// Lock order with [`Shared::complete_piece`]: `have` (when held) →
    /// `claimed` → the duplicate map. Nothing takes `have` while holding
    /// either of the other two, so the order cannot cycle.
    fn drop_claim(&self, piece: u32) {
        self.claimed.lock().unwrap().remove(&piece);
        dup_claims()
            .lock()
            .unwrap()
            .remove(&(shared_key(self), self.started, piece));
    }

    /// Store a verified piece and mark it have.
    ///
    /// The disk write runs outside the `have` lock: a whole piece write can
    /// take many milliseconds, and `have` is touched per received block and
    /// per uploaded block, so holding it over the write would serialise
    /// every connection behind the disk. To keep the write safe, the piece
    /// first reserves a per-piece write slot (see [`WriteSlot`]):
    ///
    /// - Only one copy of a piece is ever written. An endgame duplicate that
    ///   completes while the write is in progress waits for the slot, then
    ///   sees the `have` bit set and drops its copy — exactly the outcome
    ///   the previous write-under-the-lock version produced, where the
    ///   duplicate would have found the bit set on entering. A duplicate
    ///   with different bytes can never overwrite the kept copy, so the
    ///   recorded hashes always describe the bytes on disk.
    /// - Ordering is unchanged: under one `have`-lock hold the piece bit is
    ///   set, the kept copy's hashes are recorded, `remaining` drops and the
    ///   claim entry is removed. A verifier that observes `finished` (or
    ///   that every wanted piece is `have`) also observes the recorded
    ///   hashes, and uploads only ever serve pieces that are `have`, so no
    ///   partially written piece is ever read or advertised.
    pub(super) fn complete_piece(&self, piece: u32, data: &[u8]) -> io::Result<()> {
        // A duplicate finished after the piece was already kept; drop the
        // claim either way so no stale entry lingers. This needs no write
        // slot, so it stays the cheap path for endgame duplicates.
        if self.have.lock().unwrap().get(piece as usize) {
            self.drop_claim(piece);
            return Ok(());
        }
        // Own this piece's write slot for the whole completion; the guard
        // releases it on every exit path, including storage errors.
        let _slot = reserve_write_slot(self, piece);
        // Re-check now that the slot is ours: a duplicate may have completed
        // the piece while we waited for the previous writer.
        if self.have.lock().unwrap().get(piece as usize) {
            self.drop_claim(piece);
            return Ok(());
        }
        self.storage
            .lock()
            .unwrap()
            .write_at(piece as u64 * self.piece_length, data)?;
        // Hashes of the kept copy, computed before the bookkeeping so the
        // hashing does not run under the `have` lock either. The hashes
        // `verify_piece` computed for these exact bytes are reused when
        // they are still the most recent ones; otherwise they are computed
        // here. Either way the Merkle leaf is only recorded for the copy
        // that is actually kept: a duplicate download in endgame can finish
        // later with different bytes, and recording it in `verify_piece`
        // would overwrite the hash of the accepted piece and make the final
        // root check fail.
        let memo_sha;
        let memo_v2;
        {
            let memo = verified_hash_memo().lock().unwrap();
            let (sha, v2) = memo_matches(&memo, self, piece);
            memo_sha = sha;
            memo_v2 = v2;
        }
        let v2_leaf = memo_v2.or_else(|| {
            self.v2_pieces
                .get(piece as usize)
                .and_then(Option::as_ref)
                .map(|entry| entry.compute(data))
        });
        let sha_leaf = match memo_sha {
            Some(hash) => Some(hash),
            None if self.merkle_leaves.is_some() => Some(sha1::sha1(data)),
            None => None,
        };
        {
            let mut have = self.have.lock().unwrap();
            have.set(piece as usize);
            if let (Some(recorded), Some(computed)) = (&self.v2_leaves, v2_leaf) {
                if let Some(slot) = recorded.lock().unwrap().get_mut(piece as usize) {
                    *slot = Some(computed);
                }
            }
            if let (Some(recorded), Some(hash)) = (&self.merkle_leaves, sha_leaf) {
                if let Some(slot) = recorded.lock().unwrap().get_mut(piece as usize) {
                    *slot = Some(hash);
                }
            }
            if self.wanted.get(piece as usize) {
                // Saturating: a piece that was never counted must not wrap.
                let _ =
                    self.remaining
                        .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                            remaining.checked_sub(1)
                        });
            }
            // The piece is ours: its claim entry must not look stale, and
            // its downloader cap is done counting.
            self.drop_claim(piece);
        }
        self.downloaded
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        let total = self.downloaded.load(Ordering::Relaxed);
        *self.last_progress.lock().unwrap() = Instant::now();
        self.report(total);
        if self.remaining.load(Ordering::Relaxed) == 0 {
            self.finished.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
}
