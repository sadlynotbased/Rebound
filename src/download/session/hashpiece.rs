use super::*;

/// Longest block request served, matching the plain piece path.
const MAX_REQUEST_LENGTH: u32 = 128 * 1024;

/// Serve a block request, preferring a BEP 30 `Tr_hashpiece` when the peer
/// supports it and the piece can be proven.
///
/// Returns whether anything was sent. Falling back to a plain `piece` keeps
/// non-Merkle peers and pieces whose Merkle path is not known yet working, so
/// hashing never blocks an upload.
pub(super) fn serve_piece(
    stream: &mut PeerStream,
    shared: &Shared,
    peer_hashpiece_id: Option<u8>,
    index: u32,
    begin: u32,
    length: u32,
) -> io::Result<bool> {
    if let Some(id) = peer_hashpiece_id {
        if serve_hashpiece(stream, shared, id, index, begin, length)? {
            return Ok(true);
        }
    }
    serve_request(stream, shared, index, begin, length)
}

/// Send one subpiece as a `Tr_hashpiece` message.
///
/// Returns `false` when the request cannot be served as a hashpiece, so the
/// caller sends an ordinary `piece` instead. BEP 30 puts the hash list only on
/// the first subpiece (`begin == 0`); later subpieces carry an empty list.
fn serve_hashpiece(
    stream: &mut PeerStream,
    shared: &Shared,
    id: u8,
    index: u32,
    begin: u32,
    length: u32,
) -> io::Result<bool> {
    // Only a Merkle torrent has a BEP 30 tree to prove a piece against.
    if shared.merkle_root.is_none() {
        return Ok(false);
    }
    if (index as usize) >= shared.num_pieces || length == 0 || length > MAX_REQUEST_LENGTH {
        return Ok(false);
    }
    if begin as u64 + length as u64 > shared.piece_len(index) {
        return Ok(false);
    }
    if !shared.have.lock().unwrap().get(index as usize) || !shared.servable.get(index as usize) {
        return Ok(false);
    }
    let hashes = if begin == 0 {
        // Build from the hashes known so far. A missing uncle means a plain
        // piece is sent now rather than waiting for it to arrive.
        let Some(path) = shared.merkle_path(index as usize) else {
            return Ok(false);
        };
        // Never send a path that does not fold to the trusted root.
        if path.last().map(|node| node.1) != shared.merkle_root {
            return Ok(false);
        }
        path.into_iter()
            .map(|(offset, hash)| extension::HashNode { offset, hash })
            .collect()
    } else {
        Vec::new()
    };
    let mut data = vec![0u8; length as usize];
    shared
        .storage
        .lock()
        .unwrap()
        .read_at(index as u64 * shared.piece_length + begin as u64, &mut data)?;
    let message = extension::HashPiece {
        index,
        begin,
        hashes,
        data,
    };
    wire::write_message(
        stream,
        &wire::Message::Extended {
            id,
            payload: extension::encode_hashpiece(&message),
        },
    )?;
    Ok(true)
}
