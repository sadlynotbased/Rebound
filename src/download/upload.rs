use super::*;

/// Serve a block request from a peer. Returns whether anything was sent.
pub(super) fn serve_request(
    stream: &mut PeerStream,
    shared: &Shared,
    index: u32,
    begin: u32,
    length: u32,
) -> io::Result<bool> {
    if (index as usize) >= shared.num_pieces || length == 0 || length > 128 * 1024 {
        return Ok(false);
    }
    if begin as u64 + length as u64 > shared.piece_len(index) {
        return Ok(false);
    }
    if !shared.have.lock().unwrap().get(index as usize) || !shared.servable.get(index as usize) {
        return Ok(false);
    }
    let mut buffer = vec![0u8; length as usize];
    shared.storage.lock().unwrap().read_at(
        index as u64 * shared.piece_length + begin as u64,
        &mut buffer,
    )?;
    wire::write_message(
        stream,
        &wire::Message::Piece {
            index,
            begin,
            data: buffer,
        },
    )?;
    Ok(true)
}
