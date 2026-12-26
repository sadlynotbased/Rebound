use super::*;
use crate::bencode::{self, Value};
use crate::peer::{extension, handshake, wire};
use crate::sha1;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

/// Accept the next plaintext BitTorrent connection. MSE attempts (which
/// the client tries first) are dropped so it falls back to plaintext.
fn accept_plaintext(listener: &TcpListener) -> TcpStream {
    loop {
        let (socket, _) = listener.accept().unwrap();
        let mut header = [0u8; 20];
        let mut read = 0;
        while read < header.len() {
            match socket.peek(&mut header[read..]) {
                Ok(0) | Err(_) => break,
                Ok(count) => read += count,
            }
        }
        if read == header.len() && header[0] == 19 && &header[1..] == handshake::PROTOCOL {
            return socket;
        }
    }
}

#[test]
fn fetches_metadata_from_a_peer() {
    // A metadata blob spanning multiple 16 KiB pieces.
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("big.bin")),
        ("piece length", Value::int(16384)),
        ("pieces", Value::bytes(vec![0x42; 20])),
        ("length", Value::int(40000)),
        ("comment", Value::bytes(vec![b'x'; 40_000])),
    ]));
    assert!(info.len() > METADATA_PIECE_SIZE * 2);
    let info_hash = sha1::sha1(&info);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_info = info.clone();
    let server = thread::spawn(move || {
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();

        match wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap()
        {
            wire::Message::Extended { id: 0, .. } => {}
            other => panic!("expected extension handshake, got {other:?}"),
        }
        // Advertise a ut_metadata id different from ours: messages sent
        // to the client must use the client's id, not ours.
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(server_info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();

        let piece_count = server_info.len().div_ceil(METADATA_PIECE_SIZE);
        for _ in 0..piece_count {
            let message = wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap();
            let wire::Message::Extended { id: 2, payload } = message else {
                panic!("expected ut_metadata request, got {message:?}");
            };
            let extension::MetadataMessage::Request { piece } =
                extension::decode_metadata_message(&payload).unwrap()
            else {
                panic!("expected metadata request");
            };
            let begin = piece as usize * METADATA_PIECE_SIZE;
            let end = (begin + METADATA_PIECE_SIZE).min(server_info.len());
            let mut payload = bencode::encode_to_vec(&Value::dict([
                ("msg_type", Value::int(1)),
                ("piece", Value::int(piece as i64)),
                ("total_size", Value::int(server_info.len() as i64)),
            ]));
            payload.extend_from_slice(&server_info[begin..end]);
            wire::write_message(&mut socket, &wire::Message::Extended { id: 1, payload }).unwrap();
        }
    });

    let mut stream =
        crate::peer::connect(address, &info_hash, &[b'A'; 20], Duration::from_secs(5)).unwrap();
    let fetched = fetch(&mut stream, &info_hash).unwrap();
    assert_eq!(fetched, info);
    server.join().unwrap();
}

#[test]
fn fetches_v2_metadata_over_a_v2_handshake() {
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("v2.bin")),
        ("piece length", Value::int(16)),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([("v2.bin", v2_file(1, Some([7u8; 32])))]),
        ),
    ]));
    let full = sha256(&info);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_info = info.clone();
    let server = thread::spawn(move || {
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        let received = handshake::read_v2(&mut socket, &full).unwrap();
        assert!(received.supports_v2());
        handshake::write_v2(&mut socket, &full, &[b'F'; 20], true, false).unwrap();

        let _ = wire::read_message_buf(&mut socket, &mut wire_buf).unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(server_info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();

        let message = wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap();
        let wire::Message::Extended { payload, .. } = message else {
            panic!("expected ut_metadata request, got {message:?}");
        };
        let extension::MetadataMessage::Request { piece } =
            extension::decode_metadata_message(&payload).unwrap()
        else {
            panic!("expected metadata request");
        };
        let mut payload = bencode::encode_to_vec(&Value::dict([
            ("msg_type", Value::int(1)),
            ("piece", Value::int(piece as i64)),
            ("total_size", Value::int(server_info.len() as i64)),
        ]));
        payload.extend_from_slice(&server_info);
        wire::write_message(&mut socket, &wire::Message::Extended { id: 1, payload }).unwrap();
    });

    let (mut stream, _) =
        crate::peer::connect_with_handshake_v2(address, &full, &[b'A'; 20], Duration::from_secs(5))
            .unwrap();
    let fetched = fetch_v2(&mut stream, &full).unwrap();
    assert_eq!(fetched, info);
    server.join().unwrap();
}

#[test]
fn rejects_metadata_with_wrong_hash() {
    let info_hash = [0u8; 20];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();
        let _ = wire::read_message_buf(&mut socket, &mut wire_buf).unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(5)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();
        let _ = wire::read_message_buf(&mut socket, &mut wire_buf).unwrap();
        let mut payload = bencode::encode_to_vec(&Value::dict([
            ("msg_type", Value::int(1)),
            ("piece", Value::int(0)),
            ("total_size", Value::int(5)),
        ]));
        payload.extend_from_slice(b"hello");
        wire::write_message(&mut socket, &wire::Message::Extended { id: 1, payload }).unwrap();
    });

    let mut stream =
        crate::peer::connect(address, &info_hash, &[b'A'; 20], Duration::from_secs(5)).unwrap();
    assert!(matches!(
        fetch(&mut stream, &info_hash),
        Err(MetadataError::HashMismatch)
    ));
    server.join().unwrap();
}

/// A data message for `piece`, bencoded header plus the piece bytes.
fn data_message(info: &[u8], id: u8, piece: u32) -> wire::Message {
    let begin = piece as usize * METADATA_PIECE_SIZE;
    let end = (begin + METADATA_PIECE_SIZE).min(info.len());
    let mut payload = bencode::encode_to_vec(&Value::dict([
        ("msg_type", Value::int(1)),
        ("piece", Value::int(piece as i64)),
        ("total_size", Value::int(info.len() as i64)),
    ]));
    payload.extend_from_slice(&info[begin..end]);
    wire::Message::Extended { id, payload }
}

#[test]
fn pipelines_every_request_before_the_first_answer() {
    // An info dictionary spanning six 16 KiB pieces. A requester that asks
    // one piece at a time would wait for each answer; the pipelined fetch
    // asks for all of them up front and assembles them in whatever order
    // they arrive.
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("pipe.bin")),
        ("piece length", Value::int(16384)),
        ("pieces", Value::bytes(vec![0x11; 20])),
        ("length", Value::int(40_000)),
        ("comment", Value::bytes(vec![b'y'; 100_000])),
    ]));
    assert!(info.len() > METADATA_PIECE_SIZE * 5);
    let info_hash = sha1::sha1(&info);
    let piece_count = info.len().div_ceil(METADATA_PIECE_SIZE);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_info = info.clone();
    let server = thread::spawn(move || {
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();
        let _ = wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(server_info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();

        // Read every request before answering any: this only completes when
        // the client has pipelined the whole stream, not one piece at a time.
        let mut asked = Vec::new();
        while asked.len() < piece_count {
            let message = wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap();
            let wire::Message::Extended { id: 2, payload } = message else {
                panic!("expected ut_metadata request, got {message:?}");
            };
            let extension::MetadataMessage::Request { piece } =
                extension::decode_metadata_message(&payload).unwrap()
            else {
                panic!("expected metadata request");
            };
            asked.push(piece);
        }
        // Answer in reverse to prove pieces are assembled out of order.
        for piece in (0..piece_count as u32).rev() {
            wire::write_message(&mut socket, &data_message(&server_info, 1, piece)).unwrap();
        }
    });

    let mut stream =
        crate::peer::connect(address, &info_hash, &[b'A'; 20], Duration::from_secs(5)).unwrap();
    let fetched = fetch(&mut stream, &info_hash).unwrap();
    assert_eq!(fetched, info);
    server.join().unwrap();
}

#[test]
fn a_rejected_piece_is_requested_again() {
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("retry.bin")),
        ("piece length", Value::int(16384)),
        ("pieces", Value::bytes(vec![0x13; 20])),
        ("length", Value::int(40_000)),
    ]));
    let info_hash = sha1::sha1(&info);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_info = info.clone();
    let server = thread::spawn(move || {
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();
        let _ = wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(server_info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();

        // Reject the piece once, then serve it when it is re-requested: the
        // exchange must recover instead of dropping the peer.
        let reject = wire::Message::Extended {
            id: 1,
            payload: bencode::encode_to_vec(&Value::dict([
                ("msg_type", Value::int(2)),
                ("piece", Value::int(0)),
            ])),
        };
        let mut rejected = false;
        loop {
            let message = wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap();
            let wire::Message::Extended { id: 2, payload } = message else {
                panic!("expected ut_metadata request, got {message:?}");
            };
            let extension::MetadataMessage::Request { piece } =
                extension::decode_metadata_message(&payload).unwrap()
            else {
                panic!("expected metadata request");
            };
            if piece == 0 && !rejected {
                rejected = true;
                wire::write_message(&mut socket, &reject).unwrap();
                continue;
            }
            wire::write_message(&mut socket, &data_message(&server_info, 1, piece)).unwrap();
            break;
        }
    });

    let mut stream =
        crate::peer::connect(address, &info_hash, &[b'A'; 20], Duration::from_secs(5)).unwrap();
    let fetched = fetch(&mut stream, &info_hash).unwrap();
    assert_eq!(fetched, info);
    server.join().unwrap();
}

#[test]
fn a_peer_that_always_rejects_fails_the_exchange() {
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("deny.bin")),
        ("piece length", Value::int(16384)),
        ("pieces", Value::bytes(vec![0x17; 20])),
        ("length", Value::int(40_000)),
    ]));
    let info_hash = sha1::sha1(&info);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();
        let _ = wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // Refuse every request: after the retry cap the client must give up
        // on this peer rather than loop forever.
        let reject = wire::Message::Extended {
            id: 1,
            payload: bencode::encode_to_vec(&Value::dict([
                ("msg_type", Value::int(2)),
                ("piece", Value::int(0)),
            ])),
        };
        for _ in 0..4 {
            if wire::read_message_buf(&mut socket, &mut wire_buf).is_err() {
                break;
            }
            let _ = wire::write_message(&mut socket, &reject);
        }
    });

    let mut stream =
        crate::peer::connect(address, &info_hash, &[b'A'; 20], Duration::from_secs(5)).unwrap();
    assert!(matches!(
        fetch(&mut stream, &info_hash),
        Err(MetadataError::Rejected(0))
    ));
    server.join().unwrap();
}
