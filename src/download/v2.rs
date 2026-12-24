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
    /// The request is aligned down to an even piece index and always asks for
    /// the adjacent pair. BEP 52 requires `length` to be at least two, so an
    /// odd final piece requests the zero padding node next to it as well: the
    /// padded layer is a power of two, so that node is always in range. The
    /// verifier treats the padding node as the all-zero hash. `proof_layers`
    /// counts the uncle layers above the parent of the requested hashes.
    /// Returns `None` when the piece hash is already known (a single-piece
    /// file).
    pub(super) fn hash_request(&self) -> Option<(wire::HashRequestHeader, usize)> {
        let (base_layer, height) = self.hash_layers();
        if self.layer_size <= 1 {
            return None;
        }
        let aligned = self.file_piece & !1;
        // Always a valid pair: for an odd layer the second node is padding,
        // and the padded width is the next power of two above the layer size.
        let length = 2;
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
    // The hash of our piece must be one of the requested base hashes; the
    // bytes are what we actually have, so a peer cannot substitute another.
    if base.get(item.offset).copied() != Some(item.entry.compute(&item.data)) {
        return false;
    }
    // The requested hashes form an aligned power-of-two range: fold them into
    // their range root and let the remaining proof layers carry that to the
    // file root. BEP 52 omits the proof layers already implied by the range,
    // so the reply after the base hashes starts at the range root's sibling.
    let range_root = metadata::merkle_root_v2(base);
    let Some(position) = (item.header.index as usize).checked_div(length) else {
        return false;
    };
    metadata::verify_merkle_proof_v2(range_root, position, &hashes[length..], item.entry.root)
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

/// Longest hash range served for one request (BEP 52 recommends at most 512).
pub(super) const MAX_HASH_REQUEST_LENGTH: u32 = 512;
/// Most proof layers served; deeper requests are rejected to bound the work.
pub(super) const MAX_HASH_PROOF_LAYERS: u32 = 32;
/// Most hashes folded while answering one request, counted at the source
/// layer (16 KiB leaves for requests below the piece layer, piece hashes at or
/// above it).
///
/// BEP 52 caps `length` at 512 and a real file's tree is at most a few dozen
/// layers tall, so any honest request is far below this. The cap only rejects
/// genuinely abusive ranges: at two million hashes it is 32 times the old
/// limit, allows proofs that reach deep into a multi-million-piece tree, and
/// still keeps one request to roughly a minute of hashing at worst (and a
/// correspondingly bounded amount of disk reading). Folded hashes are dropped
/// as they are computed, so this is a CPU/IO bound and does not consume a
/// peer's memory share from `resources`.
pub(super) const MAX_HASH_PROOF_WORK: usize = 1 << 21;

/// One file's piece layer viewed as the leaves of its hash tree.
struct PieceLayer<'a> {
    /// Width of the padded layer, a power of two.
    width: usize,
    /// How many hashes really exist; later positions are zero padding.
    real: usize,
    hashes: LayerHashes<'a>,
}

/// Where a piece layer's hashes come from.
enum LayerHashes<'a> {
    /// Piece layers from the `.torrent`, one hash per piece.
    Torrent(&'a [[u8; 32]]),
    /// Per-piece hashes recorded during the download, by file piece.
    Recorded(Vec<Option<[u8; 32]>>),
}

impl PieceLayer<'_> {
    /// The hash at `position`, or `None` when it is not known.
    ///
    /// Positions past the real layer are the zero filler hash, matching how
    /// [`metadata::merkle_proof_v2`] pads an odd layer.
    fn hash(&self, position: usize) -> Option<[u8; 32]> {
        if position >= self.width {
            return None;
        }
        if position >= self.real {
            return Some([0u8; 32]);
        }
        match &self.hashes {
            LayerHashes::Torrent(hashes) => hashes.get(position).copied(),
            LayerHashes::Recorded(hashes) => hashes.get(position).copied().flatten(),
        }
    }

    /// A contiguous range of hashes, all of which must be known.
    fn range(&self, start: usize, length: usize) -> Option<Vec<[u8; 32]>> {
        let end = start.checked_add(length)?;
        if end > self.width {
            return None;
        }
        (start..end).map(|position| self.hash(position)).collect()
    }

    /// Root of the aligned subtree of `width` hashes starting at `start`.
    fn subtree(&self, start: usize, width: usize) -> Option<[u8; 32]> {
        let hashes = self.range(start, width)?;
        Some(metadata::merkle_root_v2(&hashes))
    }
}

/// Find the piece layer for `root`, from the torrent or recorded hashes.
///
/// The `.torrent` piece layers are authoritative. Without them (a magnet
/// download) only the piece hashes recorded as pieces arrive are known, so a
/// range touching an unknown piece cannot be served.
fn piece_layer<'a>(shared: &'a Shared, entry: &V2Piece) -> Option<PieceLayer<'a>> {
    if let Some(hashes) = shared.v2_layers.get(&entry.root) {
        return Some(PieceLayer {
            width: entry.layer_nodes,
            real: entry.layer_size,
            hashes: LayerHashes::Torrent(hashes),
        });
    }
    let recorded = shared.v2_leaves.as_ref()?.lock().ok()?;
    let mut hashes = vec![None; entry.layer_size];
    let mut mapped = false;
    for (index, piece) in shared.v2_pieces.iter().enumerate() {
        let Some(piece) = piece else {
            continue;
        };
        if piece.root != entry.root {
            continue;
        }
        mapped = true;
        if let Some(hash) = recorded.get(index).copied().flatten() {
            if let Some(slot) = hashes.get_mut(piece.file_piece) {
                *slot = Some(hash);
            }
        }
    }
    if !mapped {
        return None;
    }
    Some(PieceLayer {
        width: entry.layer_nodes,
        real: entry.layer_size,
        hashes: LayerHashes::Recorded(hashes),
    })
}

/// Leaf hashes of pieces on disk, read one 16 KiB block at a time.
///
/// A leaf position maps to a torrent piece and a block inside it. Padding
/// leaves past the end of the file are the zero filler hash and need no data;
/// any other leaf needs its piece to be present.
struct DiskLeaves<'a, 'b> {
    shared: &'a Shared,
    entry: &'a V2Piece,
    /// Torrent piece index of this file's first piece.
    anchor: usize,
    have: Bitfield,
    storage: &'b mut Storage,
    buffer: Vec<u8>,
}

impl DiskLeaves<'_, '_> {
    /// The hash of one leaf of the file's padded leaf layer.
    fn hash(&mut self, position: usize) -> Option<[u8; 32]> {
        let leaves = self.entry.leaves.max(1);
        let file_piece = position / leaves;
        let local = position % leaves;
        let piece = self.anchor.checked_add(file_piece)?;
        let piece_len = self.shared.piece_len(piece as u32) as usize;
        // `entry` is the anchor piece, but its `file_offset` only describes
        // that one position. Every position has its own offset in the file.
        let file_offset = file_piece as u64 * self.shared.piece_length;
        let file_bytes = self
            .entry
            .file_length
            .saturating_sub(file_offset)
            .min(piece_len as u64) as usize;
        let start = local * metadata::V2_BLOCK_SIZE;
        if start >= file_bytes {
            return Some([0u8; 32]);
        }
        if !self.have.get(piece) || !self.shared.servable.get(piece) {
            return None;
        }
        let end = start
            .saturating_add(metadata::V2_BLOCK_SIZE)
            .min(file_bytes);
        self.buffer.resize(end - start, 0);
        let offset = piece as u64 * self.shared.piece_length + start as u64;
        self.storage.read_at(offset, &mut self.buffer).ok()?;
        Some(metadata::sha256(&self.buffer))
    }

    /// Root of `width` leaves starting at `start`, all from disk.
    fn subtree(&mut self, start: usize, width: usize) -> Option<[u8; 32]> {
        let end = start.checked_add(width)?;
        let mut hashes = Vec::with_capacity(width);
        for position in start..end {
            hashes.push(self.hash(position)?);
        }
        Some(metadata::merkle_root_v2(&hashes))
    }
}

/// Validate the parts of a hash request shared by every layer.
///
/// `width` is the node count of the requested layer and `height` the number of
/// layers above it.
///
/// Returns `(index, length, depth, uncles)`, where `uncles` is the number of
/// proof hashes the reply appends: BEP 52 omits the first `log2(length) - 1`
/// proof layers because the requested hashes already contain them.
fn hash_shape(
    header: &wire::HashRequestHeader,
    width: usize,
    height: u32,
) -> Option<(usize, usize, u32, usize)> {
    let length = header.length as usize;
    if length < 2 || !length.is_power_of_two() || length > MAX_HASH_REQUEST_LENGTH as usize {
        return None;
    }
    let index = header.index as usize;
    if !index.is_multiple_of(length) {
        return None;
    }
    if index.checked_add(length)? > width {
        return None;
    }
    let proof_layers = header.proof_layers;
    if proof_layers > MAX_HASH_PROOF_LAYERS || proof_layers > height.saturating_sub(1) {
        return None;
    }
    let depth = length.trailing_zeros();
    let uncles = if proof_layers >= depth {
        (proof_layers - depth + 1) as usize
    } else {
        0
    };
    if uncles >= usize::BITS as usize {
        return None;
    }
    Some((index, length, depth, uncles))
}

/// Hashes folded by a reply whose source layer is `scale` layers below the
/// requested one: the range itself plus every uncle, `length * 2^uncles`.
fn hash_work(length: usize, uncles: usize, scale: u32) -> Option<usize> {
    length
        .checked_mul(1usize.checked_shl(uncles as u32)?)?
        .checked_mul(1usize.checked_shl(scale)?)
}

/// Build the `hashes` payload answering `header`, or `None` for a reject.
///
/// The tree is the file's Merkle tree: [`V2Piece`] maps the pieces root onto
/// its base layers and padded width. Any layer can be requested. Above the
/// piece layer the nodes are derived from the piece hashes (the `.torrent`
/// piece layers or hashes recorded during the download); below it they are
/// derived from piece data on disk, reusing piece hashes for uncles that reach
/// the piece layer. Only well-formed requests over a layer we know, and whose
/// proof work is bounded, are served.
///
/// Following BEP 52, `length` must be a power of two of at least two, `index`
/// must be a multiple of `length`, the range must fit the layer, and the
/// proof layers must not reach past the root. The returned list is the
/// requested hashes followed by one uncle per proof layer above them; the
/// first `log2(length) - 1` proof layers are omitted because the requested
/// hashes already contain them.
pub(super) fn hash_reply(
    shared: &Shared,
    header: &wire::HashRequestHeader,
) -> Option<Vec<[u8; 32]>> {
    // Every piece of a file describes the same layer geometry.
    let (torrent_index, entry) =
        shared
            .v2_pieces
            .iter()
            .enumerate()
            .find_map(|(index, entry)| {
                entry
                    .as_ref()
                    .filter(|entry| entry.root == header.pieces_root)
                    .map(|entry| (index, entry))
            })?;
    let piece_layer_base = entry.leaves.trailing_zeros();
    if header.base_layer >= piece_layer_base {
        if let Some(reply) = upper_layer_reply(shared, entry, header) {
            return Some(reply);
        }
        // When the piece layer is the leaf layer (16 KiB pieces) a magnet
        // download may not have recorded every piece hash yet; fall back to
        // the data on disk for the pieces we do have.
        if header.base_layer != 0 {
            return None;
        }
    }
    // Pieces of one file are contiguous in the torrent.
    let anchor = torrent_index.checked_sub(entry.file_piece)?;
    lower_layer_reply(shared, entry, anchor, header)
}

/// Answer a request for a layer at or above the piece layer.
///
/// `offset` is how many layers the request sits above the piece layer, so one
/// requested node covers `2^offset` piece hashes.
fn upper_layer_reply(
    shared: &Shared,
    entry: &V2Piece,
    header: &wire::HashRequestHeader,
) -> Option<Vec<[u8; 32]>> {
    // A single-piece file stores no piece layer to serve from.
    if entry.layer_size <= 1 {
        return None;
    }
    let piece_layer_base = entry.leaves.trailing_zeros();
    let offset = header.base_layer.checked_sub(piece_layer_base)?;
    let layer_height = entry.layer_nodes.trailing_zeros();
    if offset >= layer_height {
        return None;
    }
    let width = entry.layer_nodes.checked_shr(offset)?;
    let height_above = layer_height - offset;
    let (index, length, depth, uncles) = hash_shape(header, width, height_above)?;
    if hash_work(length, uncles, offset)? > MAX_HASH_PROOF_WORK {
        return None;
    }
    let layer = piece_layer(shared, entry)?;
    let unit = 1usize.checked_shl(offset)?;
    let mut hashes = Vec::with_capacity(length + uncles);
    for position in index..index.checked_add(length)? {
        hashes.push(layer.subtree(position.checked_shl(offset)?, unit)?);
    }
    for j in 0..uncles {
        let shift = depth as usize + j;
        let total_shift = shift.checked_add(offset as usize)?;
        if total_shift >= usize::BITS as usize {
            return None;
        }
        let node = index.checked_shr(shift as u32)?;
        let sibling = node ^ 1;
        hashes.push(layer.subtree(
            sibling.checked_shl(total_shift as u32)?,
            1usize << total_shift,
        )?);
    }
    Some(hashes)
}

/// Answer a request for a layer below the piece layer (including the 16 KiB
/// leaf layer).
///
/// The requested range and every uncle below the piece layer are computed from
/// the stored piece data; uncles at or above the piece layer reuse the piece
/// hashes, so a proof towards the root does not need data from every piece.
/// The request is rejected when any needed piece is missing or any needed
/// piece hash is unknown.
fn lower_layer_reply(
    shared: &Shared,
    entry: &V2Piece,
    anchor: usize,
    header: &wire::HashRequestHeader,
) -> Option<Vec<[u8; 32]>> {
    let piece_layer_base = entry.leaves.trailing_zeros();
    let base = header.base_layer;
    // This path only sources nodes from disk, which is at or below the piece
    // layer. `base == piece_layer_base` is allowed for the leaf-layer fallback
    // when 16 KiB pieces make both layers the same.
    if base > piece_layer_base {
        return None;
    }
    let total_height = piece_layer_base.checked_add(entry.layer_nodes.trailing_zeros())?;
    let leaves_width = entry.layer_nodes.checked_mul(entry.leaves)?;
    let width = leaves_width.checked_shr(base)?;
    let height_above = total_height.checked_sub(base)?;
    let (index, length, depth, uncles) = hash_shape(header, width, height_above)?;

    // Count the real source hashes: the range is leaf hashes at this layer,
    // while an uncle below the piece layer folds leaves and one at or above it
    // folds piece hashes. Estimating every uncle at leaf scale would reject
    // honest deep proofs near the piece layer.
    let mut work = length.checked_shl(base)?;
    for j in 0..uncles {
        let total_shift = base as usize + depth as usize + j;
        if total_shift >= usize::BITS as usize {
            return None;
        }
        let cost = if total_shift < piece_layer_base as usize {
            1usize << total_shift
        } else {
            1usize << (total_shift - piece_layer_base as usize)
        };
        work = work.checked_add(cost)?;
    }
    if work > MAX_HASH_PROOF_WORK {
        return None;
    }

    // Piece hashes are only needed for uncle subtrees at or above that layer.
    let reaches_piece_layer = uncles > 0
        && (depth as usize)
            .checked_add(uncles - 1)?
            .checked_add(base as usize)
            .is_some_and(|top| top >= piece_layer_base as usize);
    let layer = if reaches_piece_layer {
        Some(piece_layer(shared, entry)?)
    } else {
        None
    };
    let have = shared.have.lock().ok()?.clone();
    let mut storage = shared.storage.lock().ok()?;
    let mut leaves = DiskLeaves {
        shared,
        entry,
        anchor,
        have,
        storage: &mut storage,
        buffer: Vec::new(),
    };
    let unit = 1usize.checked_shl(base)?;
    let mut hashes = Vec::with_capacity(length + uncles);
    for position in index..index.checked_add(length)? {
        hashes.push(leaves.subtree(position.checked_shl(base)?, unit)?);
    }
    for j in 0..uncles {
        let shift = depth as usize + j;
        let total_shift = shift.checked_add(base as usize)?;
        if total_shift >= usize::BITS as usize {
            return None;
        }
        let node = index.checked_shr(shift as u32)?;
        let sibling = node ^ 1;
        let hash = if total_shift < piece_layer_base as usize {
            leaves.subtree(
                sibling.checked_shl(total_shift as u32)?,
                1usize << total_shift,
            )?
        } else {
            let piece_shift = total_shift - piece_layer_base as usize;
            let layer = layer.as_ref()?;
            layer.subtree(
                sibling.checked_shl(piece_shift as u32)?,
                1usize << piece_shift,
            )?
        };
        hashes.push(hash);
    }
    Some(hashes)
}

/// Remember hashes from a `hashes` reply so they can be served later.
///
/// Each base-layer hash is checked against the file's pieces root using the
/// reply's sibling and uncle hashes before it is stored, and a hash already
/// recorded for a piece is kept. Only the per-piece record in [`Shared`] is
/// updated: the `.torrent` piece layers themselves are never modified.
pub(super) fn record_hash_reply(
    shared: &Shared,
    header: &wire::HashRequestHeader,
    hashes: &[[u8; 32]],
) {
    let Some(recorded) = &shared.v2_leaves else {
        return;
    };
    let length = header.length as usize;
    let Some(base) = hashes.get(..length) else {
        return;
    };
    if base.is_empty() || length > MAX_HASH_REQUEST_LENGTH as usize {
        return;
    }
    // Bound the verification work: each base hash is folded over the uncles.
    if base.len().saturating_mul(hashes.len()) > MAX_HASH_PROOF_WORK {
        return;
    }
    // Pieces of one file are contiguous, so one anchor maps every position.
    let mut anchor = None;
    for (index, piece) in shared.v2_pieces.iter().enumerate() {
        if let Some(piece) = piece {
            if piece.root == header.pieces_root {
                anchor = Some((piece.file_piece, index));
                break;
            }
        }
    }
    let Some((anchor_piece, anchor_index)) = anchor else {
        return;
    };
    let uncles = &hashes[length..];
    let Ok(mut recorded) = recorded.lock() else {
        return;
    };
    for (offset, hash) in base.iter().enumerate() {
        let Some(position) = (header.index as usize).checked_add(offset) else {
            continue;
        };
        // A single hash has no sibling: the tree pads with the zero hash.
        let sibling = base.get(offset ^ 1).copied().unwrap_or([0u8; 32]);
        let mut proof = Vec::with_capacity(uncles.len() + 1);
        proof.push(sibling);
        proof.extend_from_slice(uncles);
        if !metadata::verify_merkle_proof_v2(*hash, position, &proof, header.pieces_root) {
            continue;
        }
        let Some(index) = position
            .checked_sub(anchor_piece)
            .and_then(|delta| anchor_index.checked_add(delta))
        else {
            continue;
        };
        let mapped = shared
            .v2_pieces
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|piece| piece.root == header.pieces_root && piece.file_piece == position);
        if !mapped {
            continue;
        }
        if let Some(slot) = recorded.get_mut(index) {
            if slot.is_none() {
                *slot = Some(*hash);
            }
        }
    }
}

/// Answer one BEP 52 hash request with `hashes` or `hash reject`.
///
/// The reply is always one of those two messages, as the spec requires, even
/// for a request we cannot serve.
pub(super) fn serve_hash_request<W: Write>(
    stream: &mut W,
    shared: &Shared,
    header: &wire::HashRequestHeader,
) -> io::Result<()> {
    let message = match hash_reply(shared, header) {
        Some(hashes) => wire::Message::Hashes {
            header: *header,
            hashes,
        },
        None => wire::Message::HashReject(*header),
    };
    wire::write_message(stream, &message)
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
        // Metadata parsing enforces the same caps; keep the allocation below
        // safe even for a directly constructed TorrentInfo.
        if piece_length > metadata::MAX_PIECE_LENGTH
            || info.piece_count() as u64 > metadata::MAX_PIECE_COUNT
        {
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
