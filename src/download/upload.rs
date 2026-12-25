use super::*;

/// Send a `piece` message without copying `data` into an intermediate
/// payload buffer.
///
/// `wire::write_message` builds the whole payload first, which would copy
/// every uploaded block twice. These three writes produce exactly the same
/// byte stream — the 4-byte length prefix, the 9-byte header, then the block
/// — so plain, encrypted and uTP transports all see an ordinary `piece`
/// message.
fn send_piece_message<W: Write>(
    stream: &mut W,
    index: u32,
    begin: u32,
    data: &[u8],
) -> io::Result<()> {
    let mut header = [0u8; 9];
    header[0] = wire::PIECE;
    header[1..5].copy_from_slice(&index.to_be_bytes());
    header[5..9].copy_from_slice(&begin.to_be_bytes());
    stream.write_all(&(data.len() as u32 + 9).to_be_bytes())?;
    stream.write_all(&header)?;
    stream.write_all(data)
}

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
    send_piece_message(stream, index, begin, &buffer)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `send_piece_message` produces the byte stream `wire::write_message`
    /// would have produced for the same `piece` message.
    #[test]
    fn sent_piece_messages_match_the_wire_encoding() {
        let data: Vec<u8> = (0..64u8).collect();
        let mut direct = Vec::new();
        wire::write_message(
            &mut direct,
            &wire::Message::Piece {
                index: 9,
                begin: 32 * 1024,
                data: data.clone(),
            },
        )
        .unwrap();
        let mut stream = Vec::new();
        send_piece_message(&mut stream, 9, 32 * 1024, &data).unwrap();
        assert_eq!(stream, direct);
    }
}
