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
/// duplicates the stalest claimed piece it can serve instead of idling, and
/// claiming refreshes the piece's timestamp, so several idle peers spread
/// over different stale pieces instead of stacking on one.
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
/// holders are duplicated.
pub(super) const CLAIM_RATE_MIN_BLOCKS: u32 = 8;

/// Blocks that slide the rate window forward without waiting for it to age
/// out, so a steadily delivering holder never accumulates a false positive.
pub(super) const CLAIM_RATE_WINDOW_BLOCKS: u32 = 32;

/// Whether a claimed piece's progress looks too slow to keep exclusive.
///
/// Stale by silence (no block for [`STALE_PIECE`]) or stale by rate (fewer
/// than [`CLAIM_RATE_MIN_BLOCKS`] blocks within the last
/// [`CLAIM_RATE_WINDOW`]).
pub(super) fn claim_is_stale(track: &ClaimTrack) -> bool {
    track.last_block.elapsed() >= STALE_PIECE
        || (track.window.elapsed() >= CLAIM_RATE_WINDOW && track.blocks < CLAIM_RATE_MIN_BLOCKS)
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
/// piece's downloaders once no block has arrived for [`STALE_PIECE`]. Pieces
/// we already have, do not want, or this peer lacks are skipped, and the
/// chosen piece's timestamp is refreshed so the next idle peer duplicates a
/// different one.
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
/// instead: see [`claim_stale_piece`].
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

    match choose_piece(&queue, &have, &availability, peer_has, allowed_fast, skip) {
        Some(position) => {
            let piece = queue.remove(position).unwrap();
            if shared.endgame() {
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
        // Claiming refreshed the timestamp, so the piece is fresh again.
        let refreshed = shared
            .stale_claims()
            .into_iter()
            .find(|&(piece, _)| piece == 5)
            .unwrap()
            .1;
        assert!(refreshed.last_block.elapsed() < Duration::from_secs(1));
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
                blocks: CLAIM_RATE_MIN_BLOCKS,
            },
        );
        assert!(matches!(
            claim_piece(&shared, None, None, None),
            Claim::Done
        ));
        std::fs::remove_dir_all(directory).unwrap();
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
