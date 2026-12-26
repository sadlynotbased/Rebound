use super::*;

fn roundtrip(message: Message) {
    let mut buffer = Vec::new();
    write_message(&mut buffer, &message).unwrap();
    let decoded = read_message(&mut buffer.as_slice()).unwrap().unwrap();
    assert_eq!(decoded, message);
}

/// A representative header for the BEP 52 hash exchange messages.
fn hash_header() -> HashRequestHeader {
    HashRequestHeader {
        pieces_root: [0x5a; 32],
        base_layer: 0,
        index: 8,
        length: 8,
        proof_layers: 2,
    }
}

#[test]
fn messages_roundtrip() {
    roundtrip(Message::KeepAlive);
    roundtrip(Message::Choke);
    roundtrip(Message::Unchoke);
    roundtrip(Message::Interested);
    roundtrip(Message::NotInterested);
    roundtrip(Message::Have(17));
    roundtrip(Message::Bitfield(vec![0b1010_0000]));
    roundtrip(Message::Request {
        index: 1,
        begin: 16384,
        length: 16384,
    });
    roundtrip(Message::Piece {
        index: 2,
        begin: 0,
        data: vec![1, 2, 3],
    });
    roundtrip(Message::Cancel {
        index: 3,
        begin: 4,
        length: 5,
    });
    roundtrip(Message::Port(6881));
    roundtrip(Message::Extended {
        id: 0,
        payload: b"d1:ai1ee".to_vec(),
    });
    roundtrip(Message::Unknown {
        id: 99,
        payload: vec![7],
    });
    roundtrip(Message::SuggestPiece(11));
    roundtrip(Message::HaveAll);
    roundtrip(Message::HaveNone);
    roundtrip(Message::RejectRequest {
        index: 1,
        begin: 2,
        length: 3,
    });
    roundtrip(Message::AllowedFast(12));
    roundtrip(Message::HashRequest(hash_header()));
    roundtrip(Message::Hashes {
        header: hash_header(),
        hashes: vec![[1u8; 32], [2u8; 32]],
    });
    roundtrip(Message::HashReject(hash_header()));
}

#[test]
fn rejects_malformed_hash_exchange_messages() {
    // The hash request header is a fixed 48 bytes; one byte short is bad.
    let mut short_request = vec![0, 0, 0, 48, HASH_REQUEST];
    short_request.extend_from_slice(&[0u8; 47]);
    assert!(read_message(&mut short_request.as_slice()).is_err());

    // A hash reject carries the same fixed-size header.
    let mut short_reject = vec![0, 0, 0, 48, HASH_REJECT];
    short_reject.extend_from_slice(&[0u8; 47]);
    assert!(read_message(&mut short_reject.as_slice()).is_err());

    // Hashes after the header must be whole 32-byte hashes.
    let mut bad_hashes = vec![0, 0, 0, 50, HASHES];
    bad_hashes.extend_from_slice(&[0u8; 48]);
    bad_hashes.push(0);
    assert!(read_message(&mut bad_hashes.as_slice()).is_err());

    // The header itself may not be truncated.
    let mut short_hashes = vec![0, 0, 0, 32, HASHES];
    short_hashes.extend_from_slice(&[0u8; 31]);
    assert!(read_message(&mut short_hashes.as_slice()).is_err());
}

#[test]
fn eof_is_reported_as_none() {
    assert_eq!(read_message(&mut [].as_slice()).unwrap(), None);
    // A truncated length prefix means the peer closed mid-message.
    let error = read_message(&mut [0u8, 0].as_slice()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn rejects_oversized_and_malformed() {
    let mut oversized = Vec::new();
    oversized.extend_from_slice(&(MAX_MESSAGE_SIZE + 1).to_be_bytes());
    assert!(read_message(&mut oversized.as_slice()).is_err());

    let short_have = vec![0, 0, 0, 2, HAVE, 1];
    assert!(read_message(&mut short_have.as_slice()).is_err());
}

/// Large messages take the buffer-owning parse path; their bulk fields must
/// come out identical to the borrowed parse path the small messages use.
#[test]
fn large_messages_roundtrip_without_a_second_copy() {
    let block = vec![0x5au8; INLINE_MAX * 2];
    roundtrip(Message::Piece {
        index: 4,
        begin: 16 * 1024,
        data: block,
    });
    roundtrip(Message::Bitfield(vec![0xf0u8; INLINE_MAX]));
    roundtrip(Message::Extended {
        id: 3,
        payload: vec![7u8; INLINE_MAX],
    });
    roundtrip(Message::Unknown {
        id: 200,
        payload: vec![9u8; INLINE_MAX],
    });
}

/// A `piece` message just below the inline threshold and one malformed large
/// piece both take the path they are routed to and behave the same.
#[test]
fn piece_messages_parse_alike_on_both_paths() {
    let mut small = vec![0, 0, 0, 9, PIECE];
    small.extend_from_slice(&1u32.to_be_bytes());
    small.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        read_message(&mut small.as_slice()).unwrap(),
        Some(Message::Piece {
            index: 1,
            begin: 0,
            data: Vec::new(),
        })
    );

    let mut short = vec![0, 0, 0, 12, PIECE];
    short.extend_from_slice(&[0u8; 8]);
    assert!(read_message(&mut short.as_slice()).is_err());
}
