use super::*;

/// Accept the next plaintext BitTorrent connection, dropping MSE attempts
/// (which the client tries first).
fn accept_plaintext(listener: &TcpListener) -> std::net::TcpStream {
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

/// End to end: fetch a synthetic v2 info dictionary over the v2 handshake,
/// resume one piece from disk, download the other, and verify the Merkle root.
#[test]
fn end_to_end_v2_metadata_exchange_resume_and_download() {
    use crate::bencode::Value;

    let piece_length = metadata::V2_BLOCK_SIZE as u64;
    let data: Vec<Vec<u8>> = (0..2)
        .map(|index| vec![0x30 + index as u8; piece_length as usize])
        .collect();
    let piece_hashes: Vec<[u8; 32]> = data.iter().map(|piece| metadata::sha256(piece)).collect();
    let file_root = metadata::merkle_root_v2(&piece_hashes);
    let info_value = Value::dict([
        ("name", Value::text("e2e.bin")),
        ("piece length", Value::int(piece_length as i64)),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([(
                "e2e.bin",
                Value::dict([(
                    "",
                    Value::dict([
                        ("length", Value::int((piece_length * 2) as i64)),
                        ("pieces root", Value::bytes(file_root.to_vec())),
                    ]),
                )]),
            )]),
        ),
    ]);
    let info_bytes = bencode::encode_to_vec(&info_value);
    let full = metadata::sha256(&info_bytes);
    let truncated = handshake::truncate_sha256(&full);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_info = info_bytes.clone();
    let server_data = data.clone();
    let server = thread::spawn(move || {
        // First connection: metadata exchange over the v2 handshake.
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        handshake::read_v2(&mut socket, &full).unwrap();
        handshake::write_v2(&mut socket, &full, &[b'S'; 20], true, false).unwrap();
        match wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap()
        {
            wire::Message::Extended { id: 0, .. } => {}
            other => panic!("expected extension handshake, got {other:?}"),
        }
        let payload = bencode::encode_to_vec(&Value::dict([
            ("m", Value::dict([("ut_metadata", Value::int(2))])),
            ("metadata_size", Value::int(server_info.len() as i64)),
        ]));
        wire::write_message(&mut socket, &wire::Message::Extended { id: 0, payload }).unwrap();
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
        assert_eq!(piece, 0);
        let mut payload = bencode::encode_to_vec(&Value::dict([
            ("msg_type", Value::int(1)),
            ("piece", Value::int(piece as i64)),
            ("total_size", Value::int(server_info.len() as i64)),
        ]));
        payload.extend_from_slice(&server_info);
        wire::write_message(&mut socket, &wire::Message::Extended { id: 1, payload }).unwrap();
        drop(socket);

        // Second connection: serve piece 1 (piece 0 was resumed from disk).
        let mut socket = accept_plaintext(&listener);
        let mut wire_buf: Vec<u8> = Vec::new();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        handshake::read_v2(&mut socket, &full).unwrap();
        handshake::write_v2(&mut socket, &full, &[b'S'; 20], true, false).unwrap();
        loop {
            match wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() {
                Some(wire::Message::Interested) => break,
                Some(_) => {}
                None => return,
            }
        }
        let mut bitfield = Bitfield::new(2);
        bitfield.set(0);
        bitfield.set(1);
        wire::write_message(
            &mut socket,
            &wire::Message::Bitfield(bitfield.as_bytes().to_vec()),
        )
        .unwrap();
        wire::write_message(&mut socket, &wire::Message::Unchoke).unwrap();
        loop {
            match wire::read_message_buf(&mut socket, &mut wire_buf) {
                Ok(Some(wire::Message::Request {
                    index,
                    begin,
                    length,
                })) => {
                    let start = begin as usize;
                    let block =
                        server_data[index as usize][start..start + length as usize].to_vec();
                    wire::write_message(
                        &mut socket,
                        &wire::Message::Piece {
                            index,
                            begin,
                            data: block,
                        },
                    )
                    .unwrap();
                }
                // Piece layers are present, so no hash request is expected.
                Ok(Some(wire::Message::HashRequest(header))) => {
                    wire::write_message(&mut socket, &wire::Message::HashReject(header)).unwrap();
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    });

    let router = Arc::new(PeerRouter::new());
    router.route(address);
    let metadata_bytes = fetch_metadata(
        &router,
        &truncated,
        Some(&full),
        &[b'C'; 20],
        Duration::from_secs(5),
        1,
    )
    .unwrap();
    assert_eq!(metadata_bytes, info_bytes);

    let info = metadata::parse_info(&metadata_bytes).unwrap();
    let mut layers = BTreeMap::new();
    layers.insert(file_root, piece_hashes.clone());
    let v2_info = metadata::parse_info_v2_with_layers(&metadata_bytes, Some(&layers))
        .unwrap()
        .unwrap();
    let bep = Bep52::new(full, &info, &v2_info).unwrap();

    // Piece 0 is already on disk: resume must keep it using the v2 layer.
    let directory = std::env::temp_dir().join(format!("rebound-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let output = directory.join("e2e.bin");
    let mut storage = Storage::create(&output, &info).unwrap();
    storage.write_at(0, &data[0]).unwrap();
    storage.flush().unwrap();

    let options = Options {
        listen: false,
        seed: false,
        enable_dht: false,
        enable_lsd: false,
        timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        retry_base: Duration::from_millis(10),
        ..Options::default()
    };
    download_pieces(
        &[address],
        &info,
        None,
        &truncated,
        &[b'C'; 20],
        storage,
        true,
        &[],
        &[],
        &[],
        4,
        Some(bep),
        &options,
        None,
    )
    .unwrap();

    assert_eq!(
        std::fs::read(&output).unwrap(),
        [data[0].clone(), data[1].clone()].concat()
    );
    server.join().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
}
