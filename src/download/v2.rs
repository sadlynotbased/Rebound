use super::*;

/// One torrent piece's position in a BEP 52 file Merkle tree.
#[derive(Clone, Copy)]
pub(super) struct V2Piece {
    /// Merkle root of the file this piece belongs to.
    pub(super) root: [u8; 32],
    /// Index of this piece within the file's piece layer.
    pub(super) file_piece: usize,
    /// Offset of the piece start within the file.
    pub(super) file_offset: u64,
    /// Length of the file in bytes.
    pub(super) file_length: u64,
    /// Width of this piece's subtree in 16 KiB leaves.
    pub(super) leaves: usize,
    /// Width of the file's piece layer (its padded tree divided by `leaves`).
    pub(super) layer_nodes: usize,
    /// Number of real hashes in the file's piece layer (the padded tree may
    /// have more nodes, but the layer itself only stores one per piece).
    pub(super) layer_size: usize,
}

impl V2Piece {
    /// How many bytes of this piece belong to the file rather than padding.
    pub(super) fn file_bytes(&self, piece_len: usize) -> usize {
        self.file_length
            .saturating_sub(self.file_offset)
            .min(piece_len as u64) as usize
    }

    /// This piece's BEP 52 Merkle hash, computed from its bytes.
    pub(super) fn compute(&self, data: &[u8]) -> [u8; 32] {
        metadata::v2_piece_hash(data, self.file_bytes(data.len()), self.leaves)
    }

    /// The hash this piece must match, when it is known without the final
    /// whole-file check.
    ///
    /// Multi-piece files get one hash per piece from `piece layers`. A file
    /// that fits in a single piece has no layer entry: its only piece hash is
    /// the file's `pieces root` itself.
    pub(super) fn expected(&self, layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>) -> Option<[u8; 32]> {
        layers
            .get(&self.root)
            .and_then(|layer| layer.get(self.file_piece).copied())
            .or_else(|| (self.layer_nodes == 1).then_some(self.root))
    }

    /// Layer of the piece hashes in the file's Merkle tree (zero = 16 KiB
    /// leaves), and the height of the tree above that layer.
    pub(super) fn hash_layers(&self) -> (u32, u32) {
        (
            self.leaves.trailing_zeros(),
            self.layer_nodes.trailing_zeros(),
        )
    }

    /// The BEP 52 hash request proving this piece, plus its offset in the
    /// returned hash list.
    ///
    /// The request is aligned down to an even piece index and normally asks
    /// for the adjacent pair. The final hash of an odd-sized layer has no
    /// sibling in the layer, so only one hash is requested there; the verifier
    /// supplies the zero padding hash itself. `proof_layers` counts the uncle
    /// layers above the parent of the requested hashes. Returns `None` when
    /// the piece hash is already known (a single-piece file).
    pub(super) fn hash_request(&self) -> Option<(wire::HashRequestHeader, usize)> {
        let (base_layer, height) = self.hash_layers();
        if self.layer_size <= 1 {
            return None;
        }
        let aligned = self.file_piece & !1;
        // Never ask past the end of the real layer: the padding node of an odd
        // layer is not stored by peers.
        let length = if aligned + 1 < self.layer_size { 2 } else { 1 };
        let header = wire::HashRequestHeader {
            pieces_root: self.root,
            base_layer,
            index: u32::try_from(aligned).ok()?,
            length,
            // One uncle per layer above the pair's parent, up to the root.
            proof_layers: height.saturating_sub(1),
        };
        Some((header, self.file_piece - aligned))
    }
}

/// How many hash requests may be outstanding on one connection.
pub(super) const HASH_REQUEST_WINDOW: usize = 4;
/// How many completed pieces may wait for a free hash request slot.
pub(super) const HASH_WAITING_LIMIT: usize = 8;
/// How many refused pieces one connection remembers.
pub(super) const HASH_REJECTED_LIMIT: usize = 1024;

/// A completed piece waiting for its BEP 52 Merkle proof.
pub(super) struct HashPending {
    pub(super) piece: u32,
    pub(super) data: Vec<u8>,
    pub(super) entry: V2Piece,
    pub(super) header: wire::HashRequestHeader,
    /// Offset of this piece's hash in the pair of requested hashes.
    pub(super) offset: usize,
}

/// Check a `hashes` reply against a pending piece.
///
/// The reply lists the requested base-layer hashes followed by the uncle
/// hashes towards the root. The piece is accepted only when the hash computed
/// from its bytes is proven to belong to the file's `pieces root`; the peer's
/// own copy of the hash is not trusted.
pub(super) fn verify_hash_reply(
    item: &HashPending,
    header: &wire::HashRequestHeader,
    hashes: &[[u8; 32]],
) -> bool {
    if *header != item.header {
        return false;
    }
    let length = item.header.length as usize;
    // Exactly the requested hashes plus the promised uncle layers: a short
    // or over-long reply must not be accepted on the off chance it still
    // folds to the root.
    if hashes.len() != length + item.header.proof_layers as usize {
        return false;
    }
    let Some(base) = hashes.get(..length) else {
        return false;
    };
    // A single requested hash has no sibling in the layer: the Merkle tree
    // pads an odd layer with the all-zero hash.
    let sibling = if length == 1 {
        [0u8; 32]
    } else {
        match base.get(1 - item.offset).copied() {
            Some(sibling) => sibling,
            None => return false,
        }
    };
    let mut proof = Vec::with_capacity(hashes.len() - length + 1);
    proof.push(sibling);
    proof.extend_from_slice(&hashes[length..]);
    let hash = item.entry.compute(&item.data);
    metadata::verify_merkle_proof_v2(hash, item.entry.file_piece, &proof, item.entry.root)
}

/// Requeue a piece whose hash proof was refused or never arrived.
///
/// Like [`Shared::requeue`] but also avoids adding a second queue entry when
/// the piece is already queued (endgame hands a piece out without removing it
/// from the queue, so the same piece can be both in flight and queued).
pub(super) fn requeue_hash_piece(shared: &Shared, piece: u32) {
    if shared.have.lock().unwrap().get(piece as usize) {
        return;
    }
    let mut queue = shared.queue.lock().unwrap();
    if !queue.contains(&piece) {
        queue.push_back(piece);
    }
}

/// Send a hash request now, or park it until an outstanding one is answered.
///
/// Returns `false` when both bounds are full: the caller then requeues the
/// piece instead of growing memory.
///
/// A piece already waiting for a proof is never queued twice: the existing
/// entry will settle it, so a duplicate download cannot complete or requeue it
/// twice. If the request cannot be written, the item is parked so the caller's
/// connection cleanup requeues its piece; that may leave `waiting` one over
/// its limit on a connection that is already dying.
pub(super) fn queue_hash_request<W: Write>(
    stream: &mut W,
    pending: &mut VecDeque<HashPending>,
    waiting: &mut VecDeque<HashPending>,
    item: HashPending,
) -> io::Result<bool> {
    if pending
        .iter()
        .chain(waiting.iter())
        .any(|other| other.piece == item.piece)
    {
        return Ok(true);
    }
    // Adjacent pieces share one request. If that request is already
    // outstanding (or parked) just attach to it: the single reply proves
    // every piece with the same header.
    let shared_header = pending
        .iter()
        .chain(waiting.iter())
        .any(|other| other.header == item.header);
    if shared_header {
        if waiting.len() < HASH_WAITING_LIMIT {
            waiting.push_back(item);
            return Ok(true);
        }
        return Ok(false);
    }
    if pending.len() < HASH_REQUEST_WINDOW {
        if let Err(error) = wire::write_message(stream, &wire::Message::HashRequest(item.header)) {
            waiting.push_back(item);
            return Err(error);
        }
        pending.push_back(item);
        Ok(true)
    } else if waiting.len() < HASH_WAITING_LIMIT {
        waiting.push_back(item);
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Send parked hash requests as outstanding slots free up.
pub(super) fn flush_hash_requests<W: Write>(
    stream: &mut W,
    pending: &mut VecDeque<HashPending>,
    waiting: &mut VecDeque<HashPending>,
) -> io::Result<()> {
    while pending.len() < HASH_REQUEST_WINDOW {
        let Some(item) = waiting.pop_front() else {
            break;
        };
        // If a request for the same header is already in flight, the item
        // needs no second request; leave it parked until that reply arrives.
        if pending.iter().any(|other| other.header == item.header) {
            waiting.push_back(item);
            // Avoid spinning over the rest of the queue for this header.
            if waiting.iter().all(|other| {
                pending
                    .iter()
                    .any(|outstanding| outstanding.header == other.header)
            }) {
                break;
            }
            continue;
        }
        if let Err(error) = wire::write_message(stream, &wire::Message::HashRequest(item.header)) {
            // Keep the item so the session's cleanup can requeue its piece.
            waiting.push_front(item);
            return Err(error);
        }
        pending.push_back(item);
    }
    Ok(())
}

/// Take every pending or waiting request with `header`.
///
/// Adjacent pieces share one header (the request covers a pair), so a single
/// reply can prove several pieces and a single reject applies to all of them.
pub(super) fn take_hash_requests(
    pending: &mut VecDeque<HashPending>,
    waiting: &mut VecDeque<HashPending>,
    header: &wire::HashRequestHeader,
) -> Vec<HashPending> {
    let mut matched = Vec::new();
    for queue in [pending, waiting] {
        let mut kept = VecDeque::with_capacity(queue.len());
        for item in queue.drain(..) {
            if item.header == *header {
                matched.push(item);
            } else {
                kept.push_back(item);
            }
        }
        *queue = kept;
    }
    matched
}

/// Remember a refused piece so this peer is not asked for it again.
///
/// The set is bounded: once it is full older refusals are forgotten, which may
/// cost one redundant request but never grows memory without limit.
pub(super) fn note_hash_rejected(rejected: &mut BTreeSet<u32>, piece: u32) {
    if rejected.len() < HASH_REJECTED_LIMIT {
        rejected.insert(piece);
    }
}

/// Check one piece against its BEP 52 Merkle hash.
///
/// Returns `true` when no immediate hash is known: the piece is then accepted
/// provisionally and its hash is checked against the file root at the end.
#[cfg(test)]
pub(super) fn verify_v2_piece(
    entry: &V2Piece,
    layers: &BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    data: &[u8],
) -> bool {
    let computed = entry.compute(data);
    entry
        .expected(layers)
        .map(|expected| expected == computed)
        .unwrap_or(true)
}

/// BEP 52 data threaded through the download engine.
pub(super) struct Bep52 {
    /// Full SHA-256 info hash, used for the v2 handshake.
    pub(super) info_hash: [u8; 32],
    /// File Merkle information per torrent piece, `None` for padding-only
    /// pieces (which are never downloaded).
    pub(super) pieces: Vec<Option<V2Piece>>,
    /// Piece-layer hashes from the `.torrent`, keyed by file `pieces root`.
    /// Empty for metadata fetched from a magnet, where roots are checked at
    /// the end instead.
    pub(super) layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
}

impl Bep52 {
    /// Map every torrent piece onto its file's Merkle tree.
    ///
    /// Returns `None` when the piece length is not a BEP 52 piece size (a power
    /// of two and at least 16 KiB), since the Merkle layers would not line up.
    pub(super) fn new(info_hash: [u8; 32], info: &TorrentInfo, v2: &V2Info) -> Option<Self> {
        let block = metadata::V2_BLOCK_SIZE as u64;
        let piece_length = info.piece_length;
        if piece_length < block || !piece_length.is_multiple_of(block) {
            return None;
        }
        let leaves = (piece_length / block) as usize;
        if !leaves.is_power_of_two() {
            return None;
        }

        let mut pieces: Vec<Option<V2Piece>> = (0..info.piece_count()).map(|_| None).collect();
        let mut v2_files = v2.files.iter();
        let mut offset = 0u64;
        for file in &info.files {
            let start = offset;
            offset = offset.saturating_add(file.length);
            if file.padding {
                continue;
            }
            let Some(entry) = v2_files.next() else {
                break;
            };
            let Some(root) = entry.pieces_root else {
                continue;
            };
            if entry.length != file.length || file.length == 0 {
                continue;
            }
            // BEP 52 pads a file's Merkle tree to a power of two of 16 KiB
            // leaves; each piece covers one subtree of that padded tree.
            let padded = file
                .length
                .div_ceil(block)
                .checked_next_power_of_two()
                .unwrap_or(0) as usize;
            let count = file.length.div_ceil(piece_length) as usize;
            let layer_nodes = padded.div_ceil(leaves);
            let first = (start / piece_length) as usize;
            for file_piece in 0..count {
                // A file that fits in one piece has no piece layer: its piece
                // hash is the file root, over its own (smaller) padded tree.
                let piece_leaves = if count == 1 { padded } else { leaves };
                if let Some(slot) = pieces.get_mut(first + file_piece) {
                    *slot = Some(V2Piece {
                        root,
                        file_piece,
                        file_offset: file_piece as u64 * piece_length,
                        file_length: file.length,
                        leaves: piece_leaves,
                        layer_nodes,
                        layer_size: count,
                    });
                }
            }
        }

        Some(Self {
            info_hash,
            pieces,
            layers: v2.piece_layers.clone(),
        })
    }
}
