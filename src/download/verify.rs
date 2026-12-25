use super::*;

/// Verify the Merkle root of a finished download when piece layers were
/// unavailable.
///
/// Without leaf hashes pieces cannot be checked as they arrive: each piece's
/// SHA-1 is only recorded, and this final check rebuilds the BEP 30 tree and
/// compares it with the root from the info dictionary. A corrupt piece is
/// therefore detected at the end rather than being discarded immediately.
/// Padding-only pieces are never stored; their bytes are zeros (BEP 47), so
/// their leaves are hashed from a zero buffer.
pub(super) fn verify_merkle_root(shared: &Shared) -> Result<(), DownloadError> {
    let Some(root) = shared.merkle_root else {
        return Ok(());
    };
    let Some(leaves) = &shared.merkle_leaves else {
        // Piece layers provided every leaf hash; parsing already checked them.
        return Ok(());
    };
    if shared.num_pieces == 0 {
        // Nothing was transferred; the spec does not define an empty root.
        return Ok(());
    }
    {
        let have = shared.have.lock().unwrap();
        if remaining_wanted(&have, &shared.wanted) > 0 {
            // The caller reports missing pieces as an incomplete download.
            return Ok(());
        }
    }
    let recorded = leaves.lock().unwrap().clone();
    if merkle_root_from_leaves(&recorded, shared.piece_length, shared.total_length) != root {
        return Err(DownloadError::Corrupt(
            "Merkle root hash does not match the downloaded pieces".to_string(),
        ));
    }
    ui::message("  Merkle root verified");
    Ok(())
}

/// Recorded piece hashes of one file, rebuilt into its BEP 52 Merkle root.
pub(super) struct V2FileTree {
    /// Width of the file's piece layer in the padded Merkle tree.
    pub(super) leaves: usize,
    /// One slot per piece-layer node; `None` is an all-padding subtree.
    pub(super) hashes: Vec<Option<[u8; 32]>>,
}

/// Verify every downloaded file's BEP 52 Merkle root.
///
/// This is the deferred check for v2 downloads: piece hashes are recorded as
/// pieces arrive and each file's piece-level tree is rebuilt here. It is the
/// only check when the torrent came from a magnet (no piece layers), and a
/// second, whole-file check when layers let each piece be verified on arrival.
///
/// The `hash request`/`hashes`/`hash reject` peer messages fetch a piece
/// proof while the download runs, but a peer may refuse them, so this final
/// check stays as the last line of defence for a magnet v2 download.
///
/// Pieces entirely beyond the end of a file are part of the padded Merkle tree
/// but are never downloaded; their hash is the root of an all-zero subtree.
pub(super) fn verify_v2_roots(shared: &Shared) -> Result<(), DownloadError> {
    let Some(recorded) = &shared.v2_leaves else {
        return Ok(());
    };
    {
        let have = shared.have.lock().unwrap();
        if remaining_wanted(&have, &shared.wanted) > 0 {
            // The caller reports missing pieces as an incomplete download.
            return Ok(());
        }
    }
    let recorded = recorded.lock().unwrap().clone();
    // Group the recorded piece hashes by file, keyed by `pieces root`.
    let mut files: BTreeMap<[u8; 32], V2FileTree> = BTreeMap::new();
    for (index, entry) in shared.v2_pieces.iter().enumerate() {
        let Some(entry) = entry else {
            continue;
        };
        let tree = files.entry(entry.root).or_insert_with(|| V2FileTree {
            leaves: entry.leaves,
            hashes: vec![None; entry.layer_nodes],
        });
        if let Some(hash) = recorded.get(index).copied().flatten() {
            if let Some(slot) = tree.hashes.get_mut(entry.file_piece) {
                *slot = Some(hash);
            }
        }
    }
    for (root, tree) in files {
        let padding = metadata::v2_piece_hash(&[], 0, tree.leaves);
        let values: Vec<[u8; 32]> = tree
            .hashes
            .into_iter()
            .map(|hash| hash.unwrap_or(padding))
            .collect();
        if metadata::merkle_root_v2(&values) != root {
            return Err(DownloadError::Corrupt(
                "v2 pieces root does not match the downloaded pieces".to_string(),
            ));
        }
    }
    ui::message("  v2 piece roots verified");
    Ok(())
}

/// Rebuild the Merkle root from recorded leaf hashes.
///
/// Unrecorded leaves belong to padding-only pieces that were never stored;
/// their bytes are zeros (BEP 47), so they hash a zero buffer of the piece's
/// length.
pub(super) fn merkle_root_from_leaves(
    leaves: &[Option<[u8; 20]>],
    piece_length: u64,
    total_length: u64,
) -> [u8; 20] {
    let hashes: Vec<[u8; 20]> = leaves
        .iter()
        .enumerate()
        .map(|(index, leaf)| match leaf {
            Some(hash) => *hash,
            None => {
                let start = index as u64 * piece_length;
                let length = total_length.saturating_sub(start).min(piece_length);
                sha1::sha1(&vec![0u8; length as usize])
            }
        })
        .collect();
    metadata::merkle_root(&hashes)
}
