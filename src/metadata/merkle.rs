//! Merkle tree helpers for BEP 30 and BEP 52.

use crate::metadata::TorrentInfo;
use crate::sha1;

/// SHA-256 of `data`, the BEP 52 info hash and Merkle tree digest.
///
/// The crate already depends on `ring` for Ed25519, so its SHA-256 is used
/// instead of adding a hand-rolled implementation.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut hash = [0u8; 32];
    if let Some(bytes) = digest.as_ref().get(..32) {
        hash.copy_from_slice(bytes);
    }
    hash
}

/// BEP 52 block size: the leaves of a file's Merkle tree cover 16 KiB.
pub const V2_BLOCK_SIZE: usize = 16 * 1024;

/// Root of the BEP 52 Merkle tree over the 16 KiB blocks of one piece.
///
/// `data` holds the piece bytes, `file_bytes` is how many of them belong to
/// the file (the rest is BEP 47 padding) and `leaves` is the width of the
/// piece's subtree in 16 KiB leaves, a power of two. Blocks entirely past the
/// end of the file use the all-zero filler hash BEP 52 specifies, while a
/// final partial block is hashed as-is.
pub fn v2_piece_hash(data: &[u8], file_bytes: usize, leaves: usize) -> [u8; 32] {
    let width = leaves.max(1);
    let mut level = Vec::with_capacity(width);
    for index in 0..width {
        let start = index * V2_BLOCK_SIZE;
        let end = start
            .saturating_add(V2_BLOCK_SIZE)
            .min(file_bytes)
            .min(data.len());
        if start >= end {
            level.push([0u8; 32]);
        } else {
            level.push(sha256(&data[start..end]));
        }
    }
    merkle_root_v2(&level)
}

/// Root of a BEP 52 Merkle tree given its leaf hashes.
///
/// Leaves are padded with the all-zero hash to the next power of two, then
/// every level hashes each pair of children with SHA-256. A single leaf is its
/// own root; an empty list has the all-zero root.
pub fn merkle_root_v2(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level = leaves.to_vec();
    let Some(mut width) = level.len().checked_next_power_of_two() else {
        return [0u8; 32];
    };
    level.resize(width, [0u8; 32]);
    while width > 1 {
        for index in 0..width / 2 {
            let mut pair = [0u8; 64];
            pair[..32].copy_from_slice(&level[index * 2]);
            pair[32..].copy_from_slice(&level[index * 2 + 1]);
            level[index] = sha256(&pair);
        }
        width /= 2;
        level.truncate(width);
    }
    level[0]
}

/// SHA-256 of two child hashes: one internal node of a BEP 52 Merkle tree.
fn hash_pair_v2(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(left);
    pair[32..].copy_from_slice(right);
    sha256(&pair)
}

/// Uncle hashes proving one hash of `hashes` belongs to a Merkle root.
///
/// `hashes` is one layer of a file's Merkle tree, typically the piece-level
/// hashes from `piece layers`, and `index` selects the hash to prove. The
/// result is ordered from the layer just above `hashes` towards the root, the
/// same order the BEP 52 `hashes` message uses. A short list is padded with
/// the all-zero filler hash like [`merkle_root_v2`], so the proof also works
/// for a final piece layer that is not a power of two.
///
/// Returns `None` when `index` is outside `hashes`.
pub fn merkle_proof_v2(hashes: &[[u8; 32]], index: usize) -> Option<Vec<[u8; 32]>> {
    if index >= hashes.len() {
        return None;
    }
    let width = hashes.len().checked_next_power_of_two()?;
    let mut level = hashes.to_vec();
    level.resize(width, [0u8; 32]);
    let mut position = index;
    let mut proof = Vec::new();
    while level.len() > 1 {
        // The sibling of a node sits at the other half of its pair.
        proof.push(*level.get(position ^ 1)?);
        let mut parents = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            parents.push(hash_pair_v2(&pair[0], &pair[1]));
        }
        level = parents;
        position /= 2;
    }
    Some(proof)
}

/// Check a Merkle proof for `hash` at `index` against a known `root`.
///
/// `proof` holds the uncle hashes from the layer above `hash` towards the
/// root, as returned by [`merkle_proof_v2`]. Returns false for a wrong hash,
/// a wrong root, a truncated or over-long proof, or an index that does not fit
/// the tree height implied by the proof.
pub fn verify_merkle_proof_v2(
    hash: [u8; 32],
    index: usize,
    proof: &[[u8; 32]],
    root: [u8; 32],
) -> bool {
    // A proof with `height` uncles covers a tree of 2^height leaves, so an
    // index outside that range cannot be valid (its high bits are ignored).
    if proof.len() < usize::BITS as usize && index >= (1usize << proof.len()) {
        return false;
    }
    let mut current = hash;
    let mut position = index;
    for sibling in proof {
        current = if position & 1 == 0 {
            hash_pair_v2(&current, sibling)
        } else {
            hash_pair_v2(sibling, &current)
        };
        position /= 2;
    }
    current == root
}

/// Sibling of a node in a breadth-first binary tree.
///
/// Children of node `i` are `2i + 1` (left, odd) and `2i + 2` (right, even),
/// so siblings are consecutive and the left one has the odd offset.
fn merkle_sibling(node: usize) -> usize {
    if node % 2 == 1 {
        node.saturating_add(1)
    } else {
        node.saturating_sub(1)
    }
}

/// Parent of a node in a breadth-first binary tree; the root is its own
/// parent so callers can stop on offset zero.
fn merkle_parent(node: usize) -> usize {
    node.saturating_sub(1) / 2
}

/// SHA-1 of two child hashes: one internal node of a BEP 30 Merkle tree.
fn hash_pair(left: &[u8; 20], right: &[u8; 20]) -> [u8; 20] {
    let mut pair = [0u8; 40];
    pair[..20].copy_from_slice(left);
    pair[20..].copy_from_slice(right);
    sha1::sha1(&pair)
}

/// Check a BEP 30 hash list proving `piece_hash` is leaf `piece` of a tree.
///
/// `leaves` is the width of the padded leaf layer (a power of two, the next
/// one above the piece count) and `root` the trusted root hash from the info
/// dictionary. `path` is the hash list of a `Tr_hashpiece` message: pairs of
/// breadth-first node offset and hash, starting with the piece's own hash and
/// continuing with its sibling and uncles towards the root (offset zero). The
/// piece hash must already have been recomputed from the received bytes.
///
/// Returns false for a wrong piece hash, a wrong root, a missing uncle, a
/// truncated path, duplicate offsets with conflicting hashes, or a piece or
/// leaf count that does not fit the tree.
pub fn verify_merkle_path(
    piece_hash: [u8; 20],
    piece: usize,
    leaves: usize,
    path: &[(usize, [u8; 20])],
    root: [u8; 20],
) -> bool {
    if leaves == 0 || !leaves.is_power_of_two() || piece >= leaves {
        return false;
    }
    let mut nodes = std::collections::BTreeMap::new();
    for &(offset, hash) in path {
        match nodes.insert(offset, hash) {
            // A node repeated with a different hash is contradictory.
            Some(existing) if existing != hash => return false,
            _ => {}
        }
    }
    let mut node = leaves - 1 + piece;
    // The spec lists the piece's own hash first; when present it must agree
    // with the bytes we actually received.
    if let Some(own) = nodes.get(&node) {
        if *own != piece_hash {
            return false;
        }
    }
    let mut current = piece_hash;
    while node > 0 {
        let sibling = merkle_sibling(node);
        let Some(hash) = nodes.get(&sibling) else {
            return false;
        };
        current = if node % 2 == 1 {
            hash_pair(&current, hash)
        } else {
            hash_pair(hash, &current)
        };
        node = merkle_parent(node);
    }
    current == root
}

/// Root of the BEP 30 Merkle tree over `leaves`.
///
/// The leaves are padded with the filler hash (twenty zero bytes) up to the
/// next power of two, then each level hashes every pair of children from left
/// to right. A single leaf is its own root; an empty list has the all-zero
/// root.
pub fn merkle_root(leaves: &[[u8; 20]]) -> [u8; 20] {
    if leaves.is_empty() {
        return [0u8; 20];
    }
    let mut level = leaves.to_vec();
    let Some(mut width) = level.len().checked_next_power_of_two() else {
        return [0u8; 20];
    };
    level.resize(width, [0u8; 20]);
    while width > 1 {
        for index in 0..width / 2 {
            let mut pair = [0u8; 40];
            pair[..20].copy_from_slice(&level[index * 2]);
            pair[20..].copy_from_slice(&level[index * 2 + 1]);
            level[index] = sha1::sha1(&pair);
        }
        width /= 2;
        level.truncate(width);
    }
    level[0]
}

/// BEP 30 hash list for `piece`: its own hash, its sibling and its uncles up
/// to and including the root.
///
/// `hashes` holds one SHA-1 hash per piece in piece order; the leaf layer is
/// padded with the all-zero filler hash to the next power of two, exactly like
/// [`merkle_root`]. Every returned entry is a `(breadth-first offset, hash)`
/// pair, the layout a `Tr_hashpiece` message carries: the piece's own hash
/// first, then the nodes needed to fold it back to offset zero.
///
/// Returns `None` when `piece` is outside `hashes` or the padded tree is too
/// large to address.
pub fn merkle_path(hashes: &[[u8; 20]], piece: usize) -> Option<Vec<(usize, [u8; 20])>> {
    let own = *hashes.get(piece)?;
    let width = hashes.len().checked_next_power_of_two()?;
    let mut level = hashes.to_vec();
    level.resize(width, [0u8; 20]);
    let mut position = piece;
    let leaf = width.checked_sub(1)?.checked_add(piece)?;
    let mut path = vec![(leaf, own)];
    while level.len() > 1 {
        let base = level.len() - 1;
        path.push((base.checked_add(position ^ 1)?, level[position ^ 1]));
        let mut parents = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            parents.push(hash_pair(&pair[0], &pair[1]));
        }
        level = parents;
        position /= 2;
    }
    // A single leaf is already the root; otherwise append the root itself.
    if path.last().map(|node| node.0) != Some(0) {
        path.push((0, level[0]));
    }
    Some(path)
}

/// BEP 30 hash list for `piece` from whatever SHA-1 piece hashes are known.
///
/// `hashes` holds one optional hash per piece in piece order; a missing entry
/// is a piece whose hash has not been computed yet. The leaf layer is padded
/// with the all-zero filler hash to the next power of two, exactly like
/// [`merkle_root`], so hashes past the end of `hashes` are known filler.
///
/// Returns `None` as soon as the piece's own hash or any uncle on its path to
/// the root is unknown: a partial path cannot be verified. This lets the
/// upload path fall back to a plain piece instead of waiting for hashes.
pub fn merkle_path_known(
    hashes: &[Option<[u8; 20]>],
    piece: usize,
) -> Option<Vec<(usize, [u8; 20])>> {
    let own = hashes.get(piece).copied().flatten()?;
    let width = hashes.len().checked_next_power_of_two()?;
    let mut level: Vec<Option<[u8; 20]>> = hashes.to_vec();
    // Leaves beyond the piece count are the filler hash, which is known.
    level.resize(width, Some([0u8; 20]));
    let mut position = piece;
    let leaf = width.checked_sub(1)?.checked_add(piece)?;
    let mut path = vec![(leaf, own)];
    while level.len() > 1 {
        let base = level.len() - 1;
        let sibling = level.get(position ^ 1).copied().flatten()?;
        path.push((base.checked_add(position ^ 1)?, sibling));
        let mut parents = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            parents.push(match (pair[0], pair[1]) {
                (Some(left), Some(right)) => Some(hash_pair(&left, &right)),
                _ => None,
            });
        }
        level = parents;
        position /= 2;
    }
    // A single leaf is already the root; otherwise append the root itself.
    if path.last().map(|node| node.0) != Some(0) {
        path.push((0, level[0]?));
    }
    Some(path)
}

impl TorrentInfo {
    /// BEP 30 hash list for `piece`, from a full list of SHA-1 piece hashes.
    ///
    /// This is the free [`merkle_path`] reachable through a type the download
    /// code already has in scope; `None` means the piece is unknown.
    pub fn merkle_path(piece_hashes: &[[u8; 20]], piece: usize) -> Option<Vec<(usize, [u8; 20])>> {
        merkle_path(piece_hashes, piece)
    }

    /// BEP 30 hash list for `piece` from partially known SHA-1 hashes.
    ///
    /// This is the free [`merkle_path_known`] reachable through a type the
    /// download code already has in scope; `None` means a path node is still
    /// unknown.
    pub fn merkle_path_known(
        piece_hashes: &[Option<[u8; 20]>],
        piece: usize,
    ) -> Option<Vec<(usize, [u8; 20])>> {
        merkle_path_known(piece_hashes, piece)
    }
}
