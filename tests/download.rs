//! End-to-end test: a fake HTTP tracker and a fake peer serve a tiny torrent.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use rebound::bencode::{self, Value};
use rebound::download::{self, Options};
use rebound::magnet;
use rebound::metadata::METADATA_PIECE_SIZE;
use rebound::peer::{extension, handshake, wire};
use rebound::sha1;
use rebound::util;

fn temp_dir(label: &str) -> PathBuf {
    let unique = format!(
        "rebound-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let path = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn read_http_request(stream: &mut TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).unwrap();
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

/// Accept the next plaintext BitTorrent connection. MSE attempts (which the
/// client tries first) are dropped so it falls back to plaintext.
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
fn downloads_a_tiny_torrent_end_to_end() {
    // --- The torrent: 14 bytes, two pieces of 8 bytes. ---
    let data = b"hello rebound!".to_vec();
    let piece_length = 8u64;
    let mut piece_hashes = Vec::new();
    for chunk in data.chunks(piece_length as usize) {
        piece_hashes.extend_from_slice(&sha1::sha1(chunk));
    }
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("test.bin")),
        ("length", Value::int(data.len() as i64)),
        ("piece length", Value::int(piece_length as i64)),
        ("pieces", Value::bytes(piece_hashes)),
    ]));
    let info_hash = sha1::sha1(&info);

    // --- Fake peer: serves metadata, then pieces. ---
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_address = peer_listener.local_addr().unwrap();
    let peer_data = data.clone();
    let peer_info = info.clone();
    let peer = thread::spawn(move || {
        for connection in 0..2 {
            let mut socket = accept_plaintext(&peer_listener);
            let mut wire_buf: Vec<u8> = Vec::new();
            let _ = handshake::read(&mut socket, &info_hash).unwrap();
            handshake::write(&mut socket, &info_hash, &[b'P'; 20], true, false).unwrap();

            if connection == 0 {
                // Metadata exchange.
                match wire::read_message_buf(&mut socket, &mut wire_buf)
                    .unwrap()
                    .unwrap()
                {
                    wire::Message::Extended { id: 0, .. } => {}
                    other => panic!("expected extension handshake, got {other:?}"),
                }
                // Advertise a ut_metadata id different from the client's.
                let payload = bencode::encode_to_vec(&Value::dict([
                    ("m", Value::dict([("ut_metadata", Value::int(2))])),
                    ("metadata_size", Value::int(peer_info.len() as i64)),
                ]));
                wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload })
                    .unwrap();

                let piece_count = peer_info.len().div_ceil(METADATA_PIECE_SIZE);
                for _ in 0..piece_count {
                    let wire::Message::Extended { id: 2, payload } =
                        wire::read_message_buf(&mut socket, &mut wire_buf)
                            .unwrap()
                            .unwrap()
                    else {
                        panic!("expected ut_metadata request");
                    };
                    let extension::MetadataMessage::Request { piece } =
                        extension::decode_metadata_message(&payload).unwrap()
                    else {
                        panic!("expected metadata request");
                    };
                    let begin = piece as usize * METADATA_PIECE_SIZE;
                    let end = (begin + METADATA_PIECE_SIZE).min(peer_info.len());
                    let mut payload = bencode::encode_to_vec(&Value::dict([
                        ("msg_type", Value::int(1)),
                        ("piece", Value::int(piece as i64)),
                        ("total_size", Value::int(peer_info.len() as i64)),
                    ]));
                    payload.extend_from_slice(&peer_info[begin..end]);
                    wire::write_message(&mut socket, &wire::Message::Extended { id: 1, payload })
                        .unwrap();
                }
            } else {
                // Piece download.
                loop {
                    match wire::read_message_buf(&mut socket, &mut wire_buf)
                        .unwrap()
                        .unwrap()
                    {
                        wire::Message::Interested => break,
                        wire::Message::Extended { .. }
                        | wire::Message::Bitfield(_)
                        | wire::Message::HaveAll
                        | wire::Message::HaveNone
                        | wire::Message::Have(_) => {}
                        other => panic!("expected interested, got {other:?}"),
                    }
                }
                wire::write_message(&mut socket, &wire::Message::Bitfield(vec![0b1100_0000]))
                    .unwrap();
                wire::write_message(&mut socket, &wire::Message::Unchoke).unwrap();
                loop {
                    match wire::read_message_buf(&mut socket, &mut wire_buf) {
                        Ok(Some(wire::Message::Request {
                            index,
                            begin,
                            length,
                        })) => {
                            let offset = index as usize * piece_length as usize + begin as usize;
                            let end = (offset + length as usize).min(peer_data.len());
                            let response = wire::Message::Piece {
                                index,
                                begin,
                                data: peer_data[offset..end].to_vec(),
                            };
                            wire::write_message(&mut socket, &response).unwrap();
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    });

    // --- Fake HTTP tracker pointing at the peer. ---
    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_address = tracker_listener.local_addr().unwrap();
    let tracker = thread::spawn(move || {
        let (mut socket, _) = tracker_listener.accept().unwrap();
        let request = read_http_request(&mut socket);
        assert!(
            request.starts_with("GET /announce?"),
            "unexpected request: {request}"
        );

        let mut compact = Vec::new();
        match peer_address.ip() {
            IpAddr::V4(ip) => compact.extend_from_slice(&ip.octets()),
            IpAddr::V6(_) => unreachable!(),
        }
        compact.extend_from_slice(&peer_address.port().to_be_bytes());
        let body = bencode::encode_to_vec(&Value::dict([
            ("interval", Value::int(60)),
            ("peers", Value::bytes(compact)),
        ]));
        let header = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        socket.write_all(header.as_bytes()).unwrap();
        socket.write_all(&body).unwrap();
    });

    // --- Run the client. ---
    let tracker_url = format!("http://{tracker_address}/announce");
    let magnet_uri = format!(
        "magnet:?xt=urn:btih:{}&tr={}",
        util::hex_encode(&info_hash),
        util::percent_encode(tracker_url.as_bytes())
    );
    let magnet = magnet::parse(&magnet_uri).unwrap();
    let directory = temp_dir("e2e");
    let output = directory.join("test.bin");
    let options = Options {
        output: Some(output.clone()),
        port: 6881,
        max_peers: 1,
        timeout: Duration::from_secs(10),
        enable_dht: false,
        enable_lsd: false,
        resume: false,
        retry_base: Duration::from_millis(50),
        idle_timeout: Duration::from_secs(10),
        refresh_interval: Duration::from_secs(600),
        listen: false,
        seed: false,
        super_seed: false,
    };
    download::run(&magnet, &options).unwrap();

    assert_eq!(std::fs::read(&output).unwrap(), data);
    peer.join().unwrap();
    tracker.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn survives_a_peer_dropping_mid_download() {
    // Two pieces; the peer drops the connection after serving the first one
    // and must be retried to finish the second.
    let data = b"resilient rebound".to_vec();
    let piece_length = 9u64;
    let mut piece_hashes = Vec::new();
    for chunk in data.chunks(piece_length as usize) {
        piece_hashes.extend_from_slice(&sha1::sha1(chunk));
    }
    let info = bencode::encode_to_vec(&Value::dict([
        ("name", Value::text("flaky.bin")),
        ("length", Value::int(data.len() as i64)),
        ("piece length", Value::int(piece_length as i64)),
        ("pieces", Value::bytes(piece_hashes)),
    ]));
    let info_hash = sha1::sha1(&info);

    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer_address = peer_listener.local_addr().unwrap();
    let peer_data = data.clone();
    let peer_info = info.clone();
    let peer = thread::spawn(move || {
        for connection in 0..3 {
            let mut socket = accept_plaintext(&peer_listener);
            let mut wire_buf: Vec<u8> = Vec::new();
            let _ = handshake::read(&mut socket, &info_hash).unwrap();
            handshake::write(&mut socket, &info_hash, &[b'Q'; 20], true, false).unwrap();

            if connection == 0 {
                // Metadata exchange.
                match wire::read_message_buf(&mut socket, &mut wire_buf)
                    .unwrap()
                    .unwrap()
                {
                    wire::Message::Extended { id: 0, .. } => {}
                    other => panic!("expected extension handshake, got {other:?}"),
                }
                // Advertise a ut_metadata id different from the client's.
                let payload = bencode::encode_to_vec(&Value::dict([
                    ("m", Value::dict([("ut_metadata", Value::int(2))])),
                    ("metadata_size", Value::int(peer_info.len() as i64)),
                ]));
                wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload })
                    .unwrap();
                let piece_count = peer_info.len().div_ceil(METADATA_PIECE_SIZE);
                for _ in 0..piece_count {
                    let wire::Message::Extended { id: 2, payload } =
                        wire::read_message_buf(&mut socket, &mut wire_buf)
                            .unwrap()
                            .unwrap()
                    else {
                        panic!("expected ut_metadata request");
                    };
                    let extension::MetadataMessage::Request { piece } =
                        extension::decode_metadata_message(&payload).unwrap()
                    else {
                        panic!("expected metadata request");
                    };
                    let begin = piece as usize * METADATA_PIECE_SIZE;
                    let end = (begin + METADATA_PIECE_SIZE).min(peer_info.len());
                    let mut payload = bencode::encode_to_vec(&Value::dict([
                        ("msg_type", Value::int(1)),
                        ("piece", Value::int(piece as i64)),
                        ("total_size", Value::int(peer_info.len() as i64)),
                    ]));
                    payload.extend_from_slice(&peer_info[begin..end]);
                    wire::write_message(&mut socket, &wire::Message::Extended { id: 1, payload })
                        .unwrap();
                }
                continue;
            }

            // Piece connection.
            loop {
                match wire::read_message_buf(&mut socket, &mut wire_buf)
                    .unwrap()
                    .unwrap()
                {
                    wire::Message::Interested => break,
                    wire::Message::Extended { .. }
                    | wire::Message::Bitfield(_)
                    | wire::Message::HaveAll
                    | wire::Message::HaveNone
                    | wire::Message::Have(_) => {}
                    other => panic!("expected interested, got {other:?}"),
                }
            }
            wire::write_message(&mut socket, &wire::Message::Bitfield(vec![0b1100_0000])).unwrap();
            wire::write_message(&mut socket, &wire::Message::Unchoke).unwrap();

            let flaky = connection == 1;
            loop {
                match wire::read_message_buf(&mut socket, &mut wire_buf) {
                    Ok(Some(wire::Message::Request {
                        index,
                        begin,
                        length,
                    })) => {
                        let offset = index as usize * piece_length as usize + begin as usize;
                        let end = (offset + length as usize).min(peer_data.len());
                        let response = wire::Message::Piece {
                            index,
                            begin,
                            data: peer_data[offset..end].to_vec(),
                        };
                        wire::write_message(&mut socket, &response).unwrap();
                        if flaky {
                            break;
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
        }
    });

    let tracker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tracker_address = tracker_listener.local_addr().unwrap();
    let tracker = thread::spawn(move || {
        let (mut socket, _) = tracker_listener.accept().unwrap();
        let _ = read_http_request(&mut socket);
        let mut compact = match peer_address.ip() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(_) => unreachable!(),
        };
        compact.extend_from_slice(&peer_address.port().to_be_bytes());
        let body = bencode::encode_to_vec(&Value::dict([
            ("interval", Value::int(60)),
            ("peers", Value::bytes(compact)),
        ]));
        let header = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        socket.write_all(header.as_bytes()).unwrap();
        socket.write_all(&body).unwrap();
    });

    let tracker_url = format!("http://{tracker_address}/announce");
    let magnet_uri = format!(
        "magnet:?xt=urn:btih:{}&tr={}",
        util::hex_encode(&info_hash),
        util::percent_encode(tracker_url.as_bytes())
    );
    let magnet = magnet::parse(&magnet_uri).unwrap();
    let directory = temp_dir("resilience");
    let output = directory.join("flaky.bin");
    let options = Options {
        output: Some(output.clone()),
        port: 6881,
        max_peers: 1,
        timeout: Duration::from_secs(10),
        enable_dht: false,
        enable_lsd: false,
        resume: false,
        retry_base: Duration::from_millis(50),
        idle_timeout: Duration::from_secs(10),
        refresh_interval: Duration::from_secs(600),
        listen: false,
        seed: false,
        super_seed: false,
    };
    download::run(&magnet, &options).unwrap();

    assert_eq!(std::fs::read(&output).unwrap(), data);
    peer.join().unwrap();
    tracker.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}
