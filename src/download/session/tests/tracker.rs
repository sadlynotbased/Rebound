use super::*;

/// Connect a fake peer to an idle session for `info_hash`.
///
/// The socket is past the BitTorrent handshake and the session's extension
/// handshake was read, so the peer can start sending extended messages.
fn spawn_idle_session(
    info_hash: [u8; 20],
) -> (
    std::net::TcpStream,
    thread::JoinHandle<()>,
    PathBuf,
    Vec<u8>,
) {
    let (shared, directory) = idle_shared_for(info_hash);
    let pool = Arc::new(PeerPool::new(&[], Duration::from_millis(10)));
    let choke = Arc::new(ChokeManager::new());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        handshake::read(&mut socket, &[1; 20]).unwrap();
        handshake::write(&mut socket, &[1; 20], &[2; 20], true, true).unwrap();
        let mut stream = PeerStream::Plain(socket);
        let mut peer_has = None;
        choke.register(1);
        let _ = run_peer(
            &mut stream,
            &shared,
            &pool,
            &choke,
            1,
            address,
            &mut peer_has,
            true,
            true,
            true,
            None,
        );
    });

    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();
    handshake::write(&mut socket, &[1; 20], &[3; 20], true, false).unwrap();
    handshake::read(&mut socket, &[1; 20]).unwrap();
    loop {
        if let wire::Message::Extended { id: 0, .. } =
            wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap()
        {
            break;
        }
    }
    (socket, server, directory, wire_buf)
}

/// A peer's handshake advertising `lt_tex` under `id`.
fn tex_handshake(id: u8, tracker_hash: Option<[u8; 20]>) -> Vec<u8> {
    let mut fields = vec![(
        "m".to_string(),
        Value::dict([("lt_tex", Value::int(id as i64))]),
    )];
    if let Some(hash) = tracker_hash {
        fields.push(("tr".to_string(), Value::bytes(hash.to_vec())));
    }
    bencode::encode_to_vec(&Value::dict(fields))
}

#[test]
fn tracker_exchange_is_stored_deduplicated_and_bounded() {
    let info_hash = [0x28; 20];
    let (mut socket, server, directory, _wire_buf) = spawn_idle_session(info_hash);
    wire::write_message(
        &mut socket,
        &wire::Message::Extended {
            id: 0,
            payload: tex_handshake(4, None),
        },
    )
    .unwrap();

    // A malformed message must not end the connection.
    wire::write_message(
        &mut socket,
        &wire::Message::Extended {
            id: extension::OUR_TEX_ID,
            payload: b"not bencode".to_vec(),
        },
    )
    .unwrap();

    // Duplicates, an unsupported scheme and a control character are dropped.
    let added = vec![
        "http://tracker.example/announce".to_string(),
        "http://tracker.example/announce".to_string(),
        "udp://tracker.example:6969".to_string(),
        "file:///etc/passwd".to_string(),
        "http://bad\u{7}/x".to_string(),
    ];
    wire::write_message(
        &mut socket,
        &wire::Message::Extended {
            id: extension::OUR_TEX_ID,
            payload: extension::encode_tracker_exchange(&added),
        },
    )
    .unwrap();

    // The valid message after the malformed one was still handled, and the
    // list holds each supported tracker exactly once.
    let expected = vec![
        "http://tracker.example/announce".to_string(),
        "udp://tracker.example:6969".to_string(),
    ];
    let deadline = Instant::now() + Duration::from_secs(2);
    while learned_trackers(&info_hash) != expected {
        assert!(Instant::now() < deadline, "trackers were not stored");
        thread::sleep(Duration::from_millis(10));
    }

    // The connection is still usable for other messages.
    wire::write_message(&mut socket, &wire::Message::Interested).unwrap();

    drop(socket);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn tracker_exchange_sends_the_full_list_once() {
    let info_hash = [0x29; 20];
    let known = vec![
        "http://a.example/announce".to_string(),
        "http://b.example/announce".to_string(),
    ];
    {
        let mut book = tracker_book().lock().unwrap();
        for url in &known {
            book.add(info_hash, url);
        }
    }
    let (mut socket, server, directory, mut wire_buf) = spawn_idle_session(info_hash);
    // The peer supports lt_tex and holds a different tracker list.
    wire::write_message(
        &mut socket,
        &wire::Message::Extended {
            id: 0,
            payload: tex_handshake(4, Some([0u8; 20])),
        },
    )
    .unwrap();

    let mut received = None;
    while received.is_none() {
        if let wire::Message::Extended { id: 4, payload } =
            wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap()
        {
            received = Some(extension::decode_tracker_exchange(&payload).unwrap());
        }
    }
    assert_eq!(received.unwrap().added, known);
    drop(socket);
    let _ = server.join();
    let _ = std::fs::remove_dir_all(directory);
}
