use super::*;

pub(super) enum Claim {
    Piece(u32),
    Rotated,
    Done,
}

/// How many queue entries are considered when choosing a piece normally.
pub(super) const CLAIM_WINDOW: usize = 64;

/// Pick the rarest piece the peer can serve.
///
/// `allowed_fast` restricts the choice to the peer's allowed-fast set, which
/// BEP 6 lets us request even while the peer is choking us. `skip` holds pieces
/// this peer already refused (BEP 52 hash rejects), which are passed over.
/// In allowed-fast mode the whole queue is scanned because allowed indices may
/// sit beyond the normal window; otherwise only the first [`CLAIM_WINDOW`]
/// entries are considered.
pub(super) fn choose_piece(
    queue: &VecDeque<u32>,
    have: &Bitfield,
    availability: &[u32],
    peer_has: Option<&Bitfield>,
    allowed_fast: Option<&BTreeSet<u32>>,
    skip: Option<&BTreeSet<u32>>,
) -> Option<usize> {
    let scan = if allowed_fast.is_some() {
        queue.len()
    } else {
        queue.len().min(CLAIM_WINDOW)
    };
    let mut best: Option<usize> = None;
    for position in 0..scan {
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

/// Claim the rarest piece the peer may serve.
///
/// While the peer is choking us, `allowed_fast` limits claims to pieces from
/// its allowed-fast set (BEP 6); when it is unchoked every piece it has is fair
/// game, exactly as before. Pieces in `skip` are never claimed from this peer.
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
        return Claim::Done;
    }

    match choose_piece(&queue, &have, &availability, peer_has, allowed_fast, skip) {
        Some(position) => {
            let piece = queue.remove(position).unwrap();
            if shared.endgame() {
                // Endgame: let another peer duplicate the request.
                queue.push_back(piece);
            }
            Claim::Piece(piece)
        }
        None if allowed_fast.is_none() => {
            // Nothing in the window: rotate so later entries get a chance.
            let front = queue.pop_front().unwrap();
            queue.push_back(front);
            Claim::Rotated
        }
        // Restricted scans cover the whole queue, so rotating cannot help.
        None => Claim::Rotated,
    }
}
