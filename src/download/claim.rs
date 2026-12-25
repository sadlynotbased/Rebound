use super::*;

pub(super) enum Claim {
    Piece(u32),
    Done,
}

/// How long a claimed piece may go without a block before an idle peer may
/// duplicate it.
///
/// Endgame recovery duplicates requests so the tail of a download is not held
/// hostage by one stalled connection. A peer with a free request window
/// duplicates the stalest claimed piece it can serve instead of idling.
/// How many idle peers may join one piece is bounded by
/// [`MAX_PIECE_DOWNLOADERS`], so they spread over different stale pieces
/// instead of stacking on one.
pub(super) const STALE_PIECE: Duration = Duration::from_secs(5);

/// Length of the progress-rate window for a claimed piece.
///
/// A holder that trickles blocks keeps its plain staleness timestamp fresh
/// while delivering almost nothing, which is how the end of a download
/// crawls: the piece stays claimed, the queue stays empty and every idle
/// connection sits blocked from helping. A piece is stale for duplication
/// when it delivered fewer than [`CLAIM_RATE_MIN_BLOCKS`] within this window.
pub(super) const CLAIM_RATE_WINDOW: Duration = Duration::from_secs(2);

/// Blocks a claimed piece must deliver per [`CLAIM_RATE_WINDOW`] to look
/// healthy. Eight blocks per two seconds is 64 KB/s: far below what any
/// unchoked connection on a real link delivers, so only genuinely slow
/// holders are duplicated. [`claim_is_stale`] scales the count by the
/// window's full age, so this is a pace, not a one-off count: a holder is
/// judged on its average rate however long the window has been open.
pub(super) const CLAIM_RATE_MIN_BLOCKS: u32 = 8;

/// Blocks that slide the rate window forward without waiting for it to age
/// out, so a steadily delivering holder never accumulates a false positive.
pub(super) const CLAIM_RATE_WINDOW_BLOCKS: u32 = 32;

/// Downloaders a claimed piece admits at once.
///
/// Endgame duplication exists to finish the tail faster, but without a
/// bound every idle connection can pile onto the same piece, spending
/// download slots and the holders' upload on copies that will never be
/// kept. The claim paths pass over a piece at this many downloaders while
/// any other piece is claimable; the count is one of live downloaders, so
/// it opens again when one requeues its piece ([`Shared::requeue`]) or the
/// piece completes. An idle peer that waits out the cap costs nothing: it
/// re-evaluates on its next poll.
pub(super) const MAX_PIECE_DOWNLOADERS: u32 = 3;

/// Duplicate admissions older than this no longer count against
/// [`MAX_PIECE_DOWNLOADERS`].
///
/// The downloader count grows on [`Shared::note_claim`] and shrinks when a
/// downloader requeues its piece, but two paths escape that accounting: a
/// hash-proof requeue (v2 torrents) never goes through
/// [`Shared::requeue`], and a connection that re-claims a piece it already
/// holds counts an admission without producing a job. Both heal here —
/// within this window every stalled downloader is reclaimed
/// ([`STALE_JOB`](session::STALE_JOB)), so an entry quiet that long counts
/// as one unknown downloader instead of an exact history. The cost is at
/// most one extra concurrent duplicate after a quiet [`DUP_LIFETIME`],
/// which the cap tolerates; the alternative, an entry stuck at the cap
/// with no live downloader, would hold the piece hostage until the idle
/// timeout.
pub(super) const DUP_LIFETIME: Duration = session::STALE_JOB;

/// Live downloader count of a claimed piece's admission entry, re-based
/// once the entry's history has expired (see [`DUP_LIFETIME`]).
fn counted_downloaders(track: &DupTrack) -> u32 {
    if track.dup_at.elapsed() >= DUP_LIFETIME {
        1
    } else {
        track.downloaders
    }
}

/// Whether `piece` may admit another downloader right now.
fn admits_downloader(shared: &Shared, piece: u32) -> bool {
    let claims = dup_claims().lock().unwrap();
    claims
        .get(&claim_key(shared, piece))
        .map(counted_downloaders)
        .unwrap_or(1)
        < MAX_PIECE_DOWNLOADERS
}

/// Claimed pieces in `queue` that are at their downloader cap.
///
/// An admission entry only counts when the piece is still live in
/// `claimed`: the admission map is keyed by the download's address, and
/// addresses are recycled, so a leftover entry from a finished download
/// must not gate a new one's pieces. The probe rides along the same scan
/// [`pick_piece`] already pays, so the per-claim cost stays proportional
/// to the scan itself.
fn capped_duplicates(
    claimed: &BTreeMap<u32, ClaimTrack>,
    shared: &Shared,
    queue: &VecDeque<u32>,
) -> BTreeSet<u32> {
    let claims = dup_claims().lock().unwrap();
    if claims.is_empty() {
        return BTreeSet::new();
    }
    queue
        .iter()
        .filter(|piece| {
            claimed.contains_key(piece)
                && claims
                    .get(&claim_key(shared, **piece))
                    .map(counted_downloaders)
                    .unwrap_or(1)
                    >= MAX_PIECE_DOWNLOADERS
        })
        .copied()
        .collect()
}

/// How many missing pieces still count as endgame for queueing, widening
/// [`Shared::endgame`]'s absolute floor of 4.
///
/// On a 436-piece torrent [`Shared::endgame`] covers only the final 4 pieces
/// (0.9%), and the claims just before that are exactly where the tail
/// crawls: every idle connection waits out a stale-claim timeout before it
/// may help. Claims are kept duplicateable from this many pieces out — or
/// the shared 1% threshold, whichever is larger, so huge torrents do not
/// start duplicating earlier than they already do. Whether an individual
/// claim stays queued is still decided per piece by
/// [`keep_claim_in_queue`].
pub(super) const ENDGAME_PIECES: usize = 8;

/// Whether a freshly claimed piece stays in the queue for duplication.
///
/// In endgame the claim is pushed back so another peer may request the piece
/// immediately, instead of every idle connection waiting for the holder's
/// claim to go stale. [`Shared::endgame`] marks the narrow version of that
/// window; [`ENDGAME_PIECES`] widens the absolute floor. A piece is only
/// left queueable when a second connected peer also holds it
/// (`availability`): a duplicate needs a peer that has the data, and a
/// single-holder piece would just idle in the queue — only the stale-claim
/// path could ever pick it up, exactly as outside endgame.
fn keep_claim_in_queue(shared: &Shared, piece: u32, availability: &[u32]) -> bool {
    let remaining = shared.remaining.load(Ordering::Relaxed);
    // `Shared::endgame` stays in the decision so this widening and the
    // shared threshold cannot drift apart.
    (shared.endgame() || remaining <= ENDGAME_PIECES.max(shared.num_pieces / 100))
        && availability
            .get(piece as usize)
            .copied()
            .is_some_and(|holders| holders >= 2)
}

/// Whether a claimed piece's progress looks too slow to keep exclusive.
///
/// Stale by silence (no block for [`STALE_PIECE`]) or stale by rate: the
/// window has aged past [`CLAIM_RATE_WINDOW`] and the blocks delivered since
/// it opened fall short of [`CLAIM_RATE_MIN_BLOCKS`] per window's worth of
/// elapsed time. Scaling by the window's age judges the holder on its
/// average pace. A fixed count would let a trickler that piles up the
/// minimum blocks over minutes — while delivering a fraction of the rate —
/// pass the check and crawl through the tail unduplicated for the minutes
/// it takes the count to reach the slide threshold again.
pub(super) fn claim_is_stale(track: &ClaimTrack) -> bool {
    let window = track.window.elapsed();
    track.last_block.elapsed() >= STALE_PIECE
        || (window >= CLAIM_RATE_WINDOW
            && u128::from(track.blocks) * CLAIM_RATE_WINDOW.as_millis()
                < u128::from(CLAIM_RATE_MIN_BLOCKS) * window.as_millis())
}

/// Pick the rarest piece the peer can serve.
///
/// `allowed_fast` restricts the choice to the peer's allowed-fast set, which
/// BEP 6 lets us request even while the peer is choking us. `skip` holds
/// pieces this peer already refused (BEP 52 hash rejects) or stalled on,
/// which are passed over. The whole queue is scanned: a window would starve
/// peers whose servable pieces sit deeper in the queue than the window, and
/// the queue is shared, so each claim removes its piece and peers spread
/// across the queue naturally.
pub(super) fn choose_piece(
    queue: &VecDeque<u32>,
    have: &Bitfield,
    availability: &[u32],
    peer_has: Option<&Bitfield>,
    allowed_fast: Option<&BTreeSet<u32>>,
    skip: Option<&BTreeSet<u32>>,
) -> Option<usize> {
    pick_piece(
        queue,
        have,
        availability,
        peer_has,
        allowed_fast,
        skip,
        None,
    )
}

/// [`choose_piece`] plus a `closed` filter.
///
/// Pieces in `closed` (claimed pieces at their downloader cap,
/// [`MAX_PIECE_DOWNLOADERS`]) are not claimable: an idle peer that waits
/// out the cap costs nothing, and the gate reopens when a downloader
/// requeues its piece or the admission history expires. Without the gate
/// every idle connection in endgame would pile onto the same piece.
fn pick_piece(
    queue: &VecDeque<u32>,
    have: &Bitfield,
    availability: &[u32],
    peer_has: Option<&Bitfield>,
    allowed_fast: Option<&BTreeSet<u32>>,
    skip: Option<&BTreeSet<u32>>,
    closed: Option<&BTreeSet<u32>>,
) -> Option<usize> {
    let mut best: Option<usize> = None;
    for position in 0..queue.len() {
        let piece = queue[position];
        let index = piece as usize;
        if have.get(index) {
            continue;
        }
        if skip.map(|skip| skip.contains(&piece)).unwrap_or(false) {
            continue;
        }
        if closed
            .map(|closed| closed.contains(&piece))
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(allowed) = allowed_fast {
            if !allowed.contains(&piece) {
                continue;
            }
        }
        if peer_has
            .map(|bitfield| !bitfield.get(index))
            .unwrap_or(false)
        {
            continue;
        }
        let score = availability[index];
        if best
            .map(|best| score < availability[queue[best] as usize])
            .unwrap_or(true)
        {
            best = Some(position);
        }
    }
    best
}

/// Duplicate the stalest claimed piece the peer may serve.
///
/// Called when the queue offers nothing claimable: every missing piece is
/// claimed by some connection, or none of them can be served by this peer.
/// Rather than idle while a stalled holder trickles, the peer joins the
/// piece's downloaders once no block has arrived for [`STALE_PIECE`] — but
/// only while the piece is below its downloader cap
/// ([`MAX_PIECE_DOWNLOADERS`]), so duplicates spread over stale pieces
/// instead of stacking on the stalest one. Pieces we already have, do not
/// want, or this peer lacks are skipped.
fn claim_stale_piece(
    shared: &Shared,
    have: &Bitfield,
    peer_has: Option<&Bitfield>,
    skip: Option<&BTreeSet<u32>>,
) -> Claim {
    for (piece, track) in shared.stale_claims() {
        if !claim_is_stale(&track) {
            // Sorted stalest first by last block, but a trickling holder can
            // be rate-stale while a silent-fresh one is not, so keep
            // scanning for the first genuinely stale claim.
            continue;
        }
        let index = piece as usize;
        if have.get(index) || !shared.wanted.get(index) {
            continue;
        }
        if skip.map(|skip| skip.contains(&piece)).unwrap_or(false) {
            continue;
        }
        if peer_has
            .map(|bitfield| !bitfield.get(index))
            .unwrap_or(false)
        {
            continue;
        }
        if !admits_downloader(shared, piece) {
            // Already at its downloader cap: another stale piece, or none,
            // gets this peer's help.
            continue;
        }
        shared.note_claim(piece);
        return Claim::Piece(piece);
    }
    Claim::Done
}

/// Claim the rarest piece the peer may serve, duplicating stale ones.
///
/// While the peer is choking us, `allowed_fast` limits claims to pieces from
/// its allowed-fast set (BEP 6); when it is unchoked every piece it has is
/// fair game. Pieces in `skip` are never claimed from this peer. When the
/// queue offers nothing claimable, a stale claimed piece is duplicated
/// instead: see [`claim_stale_piece`]. Claimed pieces at their downloader
/// cap ([`MAX_PIECE_DOWNLOADERS`]) are passed over while anything else is
/// claimable, so endgame duplicates spread instead of piling up.
pub(super) fn claim_piece(
    shared: &Shared,
    peer_has: Option<&Bitfield>,
    allowed_fast: Option<&BTreeSet<u32>>,
    skip: Option<&BTreeSet<u32>>,
) -> Claim {
    let have = shared.have.lock().unwrap();
    let availability = shared.availability.lock().unwrap();
    let mut queue = shared.queue.lock().unwrap();
    if queue.is_empty() {
        // Every missing piece is claimed by a connection, so an idle peer
        // duplicates a stale one rather than waiting for its holder.
        return if allowed_fast.is_none() {
            claim_stale_piece(shared, &have, peer_has, skip)
        } else {
            // While choked only allowed-fast pieces may be requested (BEP 6).
            Claim::Done
        };
    }

    // Claimed pieces at their downloader cap are not claimable: the scan
    // passes them over while any other piece can serve this peer. The gate
    // only matters while some queued piece is at its cap, so the common
    // case runs the plain scan.
    let claimed = shared.claimed.lock().unwrap();
    let capped = capped_duplicates(&claimed, shared, &queue);
    drop(claimed);
    let position = if capped.is_empty() {
        choose_piece(&queue, &have, &availability, peer_has, allowed_fast, skip)
    } else {
        pick_piece(
            &queue,
            &have,
            &availability,
            peer_has,
            allowed_fast,
            skip,
            Some(&capped),
        )
    };
    match position {
        Some(position) => {
            let piece = queue.remove(position).unwrap();
            if keep_claim_in_queue(shared, piece, &availability) {
                // Endgame: let another peer duplicate the request.
                queue.push_back(piece);
            }
            // Track the claim so a stalled holder can be bypassed later.
            shared.note_claim(piece);
            Claim::Piece(piece)
        }
        None if allowed_fast.is_none() => {
            // Nothing in the queue is servable by this peer: try a stale
            // duplicate of a piece somebody else is holding.
            claim_stale_piece(shared, &have, peer_has, skip)
        }
        // The restricted scan covers the whole queue, so nothing is allowed.
        None => Claim::Done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{FileEntry, TorrentInfo};

    /// A Shared state for an eight-piece torrent, with `have`/`wanted`/
    /// `queue` as given, backed by an empty file on disk. `wanted` defaults
    /// to every piece.
    fn shared_for(
        have_flags: &[bool],
        wanted_flags: Option<&[bool]>,
        queue: Vec<u32>,
    ) -> (Arc<Shared>, PathBuf) {
        let num_pieces = have_flags.len();
        let info = TorrentInfo {
            name: "claim".to_string(),
            piece_length: 16,
            pieces: vec![[0u8; 20]; num_pieces],
            files: vec![FileEntry {
                path: PathBuf::from("claim.bin"),
                length: 16 * num_pieces as u64,
                padding: false,
            }],
            is_multi: false,
            total_length: 16 * num_pieces as u64,
            private: false,
        };
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let directory =
            std::env::temp_dir().join(format!("rebound-claim-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let storage = Storage::create(&directory.join("claim.bin"), &info).unwrap();
        let mut have = Bitfield::new(num_pieces);
        for (index, flag) in have_flags.iter().enumerate() {
            if *flag {
                have.set(index);
            }
        }
        let mut wanted = all_pieces(num_pieces);
        if let Some(wanted_flags) = wanted_flags {
            for (index, flag) in wanted_flags.iter().enumerate() {
                if !flag {
                    wanted.clear(index);
                }
            }
        }
        let remaining = remaining_wanted(&have, &wanted);
        let now = Instant::now();
        let shared = Arc::new(Shared {
            info_hash: [7; 20],
            private: false,
            info_hash_v2: None,
            v2_only: false,
            v2_pieces: Vec::new(),
            v2_layers: BTreeMap::new(),
            v2_leaves: None,
            pieces: info.pieces.clone(),
            has_piece_hashes: true,
            merkle_root: None,
            merkle_leaves: None,
            piece_length: info.piece_length,
            total_length: info.total_length,
            num_pieces,
            wanted,
            have: Mutex::new(have),
            servable: all_pieces(num_pieces),
            availability: Mutex::new(vec![0; num_pieces]),
            queue: Mutex::new(VecDeque::from(queue)),
            claimed: Mutex::new(BTreeMap::new()),
            storage: Mutex::new(storage),
            downloaded: AtomicU64::new(0),
            initial_downloaded: 0,
            started: now,
            speed: Mutex::new(SpeedMeter::new(now, 0)),
            remaining: AtomicUsize::new(remaining),
            finished: AtomicBool::new(false),
            last_report: Mutex::new(now),
            last_progress: Mutex::new(now),
            super_seed: None,
        });
        (shared, directory)
    }

    /// Seed the claim tracker as if `pieces` were claimed `age` ago.
    fn claimed_ago(shared: &Shared, pieces: &[u32], age: Duration) {
        let at = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        let mut claimed = shared.claimed.lock().unwrap();
        for &piece in pieces {
            claimed.insert(
                piece,
                ClaimTrack {
                    last_block: at,
                    window: at,
                    blocks: 0,
                },
            );
        }
    }

    /// Give `piece` a duplicate-admission entry with `downloaders` recorded
    /// downloaders, last admitted `age` ago.
    fn admitted_downloaders(shared: &Shared, piece: u32, downloaders: u32, age: Duration) {
        let at = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        dup_claims().lock().unwrap().insert(
            claim_key(shared, piece),
            DupTrack {
                downloaders,
                dup_at: at,
            },
        );
    }

    /// The admission entry recorded for `piece`, if any.
    fn admission_of(shared: &Shared, piece: u32) -> Option<DupTrack> {
        dup_claims()
            .lock()
            .unwrap()
            .get(&claim_key(shared, piece))
            .copied()
    }

    #[test]
    fn a_claim_is_tracked_and_leaves_the_queue() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, vec![0, 1, 2]);
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(0)
        ));
        // Non-endgame: the claimed piece left the queue for other peers.
        assert!(!shared.queue.lock().unwrap().contains(&0));
        // The claim is tracked, so a stalled holder can be bypassed later.
        assert!(shared.stale_claims().iter().any(|&(piece, _)| piece == 0));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_empty_queue_duplicates_the_stalest_claim() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[2, 5], Duration::from_secs(30));
        let mut peer_has = Bitfield::new(8);
        peer_has.set(5);
        // The stalest piece this peer can serve wins, not the lowest index.
        assert!(matches!(
            claim_piece(&shared, Some(&peer_has), None, None),
            Claim::Piece(5)
        ));
        // The duplicate claim keeps the piece's own progress evidence: a
        // duplicate that has heard nothing must not make the (stalled)
        // holder look freshly claimed, so the piece stays stale for the
        // next idle peer and the admission cap decides who joins it.
        let track = shared
            .stale_claims()
            .into_iter()
            .find(|&(piece, _)| piece == 5)
            .unwrap()
            .1;
        assert!(track.last_block.elapsed() > Duration::from_secs(25));
        // The duplicate is one admitted downloader, counted against the cap.
        let admission = admission_of(&shared, 5).expect("duplicate admission recorded");
        assert_eq!(admission.downloaders, 1);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_piece_at_the_downloader_cap_is_not_duplicated_again() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[3], Duration::from_secs(30));
        admitted_downloaders(&shared, 3, MAX_PIECE_DOWNLOADERS, Duration::from_secs(1));
        // The only stale piece already has its fill of downloaders: the
        // idle peer waits instead of piling on.
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn an_expired_admission_history_opens_the_cap_again() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[3], Duration::from_secs(30));
        admitted_downloaders(
            &shared,
            3,
            MAX_PIECE_DOWNLOADERS,
            DUP_LIFETIME + Duration::from_secs(1),
        );
        // No downloader has been admitted within DUP_LIFETIME: every one of
        // them has completed or been reclaimed by then, so the entry counts
        // as one unknown downloader and the piece is claimable again.
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(3)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn duplicates_spread_to_the_next_stalest_piece_once_one_is_capped() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[3, 4], Duration::from_secs(30));
        admitted_downloaders(&shared, 3, MAX_PIECE_DOWNLOADERS, Duration::from_secs(1));
        // Piece 3 is the (equally) stalest but capped; piece 4 gets the
        // idle peer instead.
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(4)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_requeued_piece_frees_its_downloader_slot() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, vec![2]);
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(2)
        ));
        assert_eq!(admission_of(&shared, 2).unwrap().downloaders, 1);
        // The downloader gives the piece up: the slot is freed and the
        // entry goes entirely, so the next claim starts fresh.
        shared.requeue(2);
        assert!(admission_of(&shared, 2).is_none());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn fresh_claims_are_not_duplicated() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[2], Duration::from_secs(1));
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stale_duplicates_skip_have_unwanted_and_unservable_pieces() {
        let mut flags = [false; 8];
        flags[2] = true;
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[2, 3, 4, 6], Duration::from_secs(30));
        let mut peer_has = Bitfield::new(8);
        peer_has.set(3);
        peer_has.set(5);
        // Piece 2 is already ours, 4 is not in the peer's bitfield and 6 is
        // beyond it, so the stalest servable piece is 3.
        assert!(matches!(
            claim_piece(&shared, Some(&peer_has), None, None),
            Claim::Piece(3)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unwanted_stale_pieces_are_never_duplicated() {
        let mut wanted = [true; 8];
        wanted[6] = false;
        let (shared, directory) = shared_for(&[false; 8], Some(&wanted), Vec::new());
        claimed_ago(&shared, &[6], Duration::from_secs(30));
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_skipped_piece_is_not_duplicated_by_the_same_peer() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[1], Duration::from_secs(30));
        let skip: BTreeSet<u32> = [1].into_iter().collect();
        assert!(matches!(
            claim_piece(&shared, None, None, Some(&skip)),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn endgame_puts_the_claimed_piece_back_for_duplicates() {
        // Seven of eight pieces present: remaining = 1, which is endgame.
        let mut flags = [true; 8];
        flags[7] = false;
        let (shared, directory) = shared_for(&flags, None, vec![7]);
        // A second connected peer holds the piece, so a duplicate can claim it.
        shared.availability.lock().unwrap()[7] = 2;
        assert!(shared.endgame());
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(7)
        ));
        // Endgame keeps the piece in the queue so another peer duplicates it.
        assert!(shared.queue.lock().unwrap().contains(&7));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn endgame_queueing_starts_before_the_shared_threshold() {
        // Five of eight pieces missing: `Shared::endgame` does not apply
        // yet (5 > 4 and 500 > 8), but the widened floor covers the final
        // eight pieces, so the crawl-prone claims before the last four are
        // still duplicateable.
        let mut flags = [false; 8];
        flags[0] = true;
        flags[1] = true;
        flags[2] = true;
        let (shared, directory) = shared_for(&flags, None, vec![7]);
        assert!(!shared.endgame());
        shared.availability.lock().unwrap()[7] = 2;
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(7)
        ));
        assert!(shared.queue.lock().unwrap().contains(&7));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_single_holder_piece_leaves_the_queue_outside_the_shared_threshold() {
        // Same shortage as above, but no second peer holds the piece: a
        // duplicate is impossible, so the claim leaves the queue and the
        // stale-claim path recovers it if the holder stalls.
        let mut flags = [false; 8];
        flags[0] = true;
        flags[1] = true;
        flags[2] = true;
        let (shared, directory) = shared_for(&flags, None, vec![7]);
        assert!(!shared.endgame());
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(7)
        ));
        assert!(!shared.queue.lock().unwrap().contains(&7));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn the_stale_path_respects_allowed_fast_while_choked() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[1], Duration::from_secs(30));
        // Not allowed-fast: while choked it must not be requested.
        let allowed: BTreeSet<u32> = [6].into_iter().collect();
        assert!(matches!(
            claim_piece(&shared, None, Some(&allowed), None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_piece_claimed_then_completed_stops_being_stale() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        claimed_ago(&shared, &[1], Duration::from_secs(30));
        let data = vec![0u8; 16];
        shared.complete_piece(1, &data).unwrap();
        // Nothing left to duplicate, and the stale entry is gone.
        assert!(shared.stale_claims().is_empty());
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_trickling_claim_is_duplicated_once_its_rate_looks_slow() {
        // The holder keeps sending the occasional block, so the piece is
        // never silent-stale; too few blocks in the rate window still marks
        // it stale for duplication, or the tail of a download would crawl at
        // the trickling holder's pace.
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        let at = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let old_window = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
        shared.claimed.lock().unwrap().insert(
            6,
            ClaimTrack {
                last_block: at,
                window: old_window,
                blocks: 0,
            },
        );
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Piece(6)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_healthily_progressing_claim_is_never_duplicated() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        let at = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let old_window = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
        shared.claimed.lock().unwrap().insert(
            6,
            ClaimTrack {
                last_block: at,
                window: old_window,
                // Sixteen blocks in three seconds is well over the cutoff
                // pace of CLAIM_RATE_MIN_BLOCKS per CLAIM_RATE_WINDOW, so
                // the claim stays exclusive however the window ages.
                blocks: CLAIM_RATE_MIN_BLOCKS * 2,
            },
        );
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_slow_trickler_is_duplicated_even_once_its_count_passes_the_minimum() {
        // The holder sent the minimum block count — but over twenty-four
        // seconds. A fixed count would clear the piece for the minutes it
        // takes the window to slide, letting the tail crawl at the
        // trickler's pace; the age-scaled rate still marks it stale.
        let track = ClaimTrack {
            last_block: Instant::now(),
            window: Instant::now().checked_sub(Duration::from_secs(24)).unwrap(),
            blocks: CLAIM_RATE_MIN_BLOCKS,
        };
        assert!(claim_is_stale(&track));
    }

    #[test]
    fn enough_blocks_slide_the_rate_window_forward() {
        // A steadily delivering holder must not accumulate a stale-looking
        // window: CLAIM_RATE_WINDOW_BLOCKS blocks restart the window.
        let mut track = ClaimTrack::fresh();
        track.window = Instant::now().checked_sub(Duration::from_secs(9)).unwrap();
        for _ in 0..CLAIM_RATE_WINDOW_BLOCKS {
            track.blocks += 1;
            if track.blocks >= CLAIM_RATE_WINDOW_BLOCKS {
                track.window = Instant::now();
                track.blocks = 0;
            }
        }
        assert!(!claim_is_stale(&track));
        // The same window that never slid (a trickling holder) does look
        // stale once it has aged out with too few blocks in it.
        let mut track = ClaimTrack::fresh();
        track.window = Instant::now().checked_sub(Duration::from_secs(9)).unwrap();
        track.blocks = CLAIM_RATE_MIN_BLOCKS - 1;
        assert!(claim_is_stale(&track));
    }

    #[test]
    fn note_block_counts_progress_without_resetting_the_window() {
        let flags = [false; 8];
        let (shared, directory) = shared_for(&flags, None, Vec::new());
        let at = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
        shared.claimed.lock().unwrap().insert(
            2,
            ClaimTrack {
                last_block: at,
                window: at,
                blocks: 0,
            },
        );
        // One trickling block: the window keeps aging, the counter grows.
        shared.note_block(2);
        let track = shared.claimed.lock().unwrap().get(&2).copied().unwrap();
        assert_eq!(track.blocks, 1);
        assert!(track.window.elapsed() >= Duration::from_millis(2900));
        assert!(track.last_block.elapsed() < Duration::from_millis(100));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
