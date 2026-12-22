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
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();

        match wire::read_message(&mut socket).unwrap().unwrap() {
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
            let message = wire::read_message(&mut socket).unwrap().unwrap();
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
        let received = handshake::read_v2(&mut socket, &full).unwrap();
        assert!(received.supports_v2());
        handshake::write_v2(&mut socket, &full, &[b'F'; 20], true, false).unwrap();

        let _ = wire::read_message(&mut socket).unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(server_info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();

        let message = wire::read_message(&mut socket).unwrap().unwrap();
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
        let _ = handshake::read(&mut socket, &info_hash).unwrap();
        handshake::write(&mut socket, &info_hash, &[b'F'; 20], true, false).unwrap();
        let _ = wire::read_message(&mut socket).unwrap();
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(5)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();
        let _ = wire::read_message(&mut socket).unwrap();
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
