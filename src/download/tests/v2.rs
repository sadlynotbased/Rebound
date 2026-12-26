use super::*;

#[test]
fn deferred_merkle_root_accounts_for_padding_pieces() {
    // Three pieces of 16, 16 and 8 bytes; the middle one is padding only
    // and is never stored.
    let first = sha1::sha1(b"first piece data");
    let third = sha1::sha1(b"last");
    let leaves = [Some(first), None, Some(third)];
    let expected = metadata::merkle_root(&[first, sha1::sha1(&[0u8; 16]), third]);
    assert_eq!(merkle_root_from_leaves(&leaves, 16, 40), expected);
    // A different leaf changes the root, so a mismatch is detectable.
    assert_ne!(
        merkle_root_from_leaves(&[Some(first), None, Some([0x99; 20])], 16, 40),
        expected
    );
}

#[test]
fn hybrid_pieces_must_match_both_the_v1_hash_and_the_v2_tree() {
    let piece_length = metadata::V2_BLOCK_SIZE;
    let data: Vec<Vec<u8>> = (0..2)
        .map(|index| vec![0x10 + index as u8; piece_length])
        .collect();
    let hashes: Vec<[u8; 32]> = data.iter().map(|piece| metadata::sha256(piece)).collect();
    let root = metadata::merkle_root_v2(&hashes);
    let mut layers = BTreeMap::new();
    layers.insert(root, hashes.clone());

    // The peer's v1 hash matches the corrupt data, so only the v2 tree can
    // reject it.
    let mut corrupt = data[1].clone();
    corrupt[0] ^= 0xff;
    let fixture = v2_fixture_with(
        "hybrid",
        2,
        &[true, true],
        false,
        layers,
        vec![sha1::sha1(&data[0]), sha1::sha1(&corrupt)],
    );
    assert!(fixture.shared.verify_piece(0, &data[0]));
    assert!(!fixture.shared.verify_piece(1, &data[1]));
    assert!(!fixture.shared.verify_piece(1, &corrupt));
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn a_late_duplicate_piece_does_not_overwrite_the_recorded_leaf() {
    let fixture = v2_fixture("stale-leaf", 2, &[true, true]);
    let good = fixture.data[0].clone();
    let mut corrupt = good.clone();
    corrupt[0] ^= 0xff;

    // The good copy arrives and is accepted first.
    assert!(fixture.shared.verify_piece(0, &good));
    fixture.shared.complete_piece(0, &good).unwrap();

    // Endgame hands the same piece out again; a corrupt duplicate finishes
    // later. It must not replace the recorded hash of the accepted copy.
    assert!(fixture.shared.verify_piece(0, &corrupt));
    fixture.shared.complete_piece(0, &corrupt).unwrap();

    let recorded = fixture.shared.v2_leaves.as_ref().unwrap().lock().unwrap()[0];
    assert_eq!(recorded, Some(fixture.hashes[0]));
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn an_unproven_web_seed_piece_is_refused_without_a_final_root_check() {
    let mut fixture = v2_fixture("unproven", 2, &[true, true]);
    let data = fixture.data[0].clone();
    let shared = Arc::get_mut(&mut fixture.shared).expect("sole reference");
    // A BEP 53 selection disables the deferred root check.
    shared.v2_leaves = None;
    let result = accept_piece(0, &data, shared);
    assert!(result.is_err(), "an unverifiable piece must not complete");
    assert!(!shared.have.lock().unwrap().get(0));
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn bep52_refuses_metadata_above_the_allocation_caps() {
    let huge_piece = metadata::MAX_PIECE_LENGTH * 2;
    let info = TorrentInfo {
        name: "big.bin".to_string(),
        piece_length: huge_piece,
        pieces: Vec::new(),
        files: vec![metadata::FileEntry {
            path: PathBuf::from("big.bin"),
            length: huge_piece,
            padding: false,
        }],
        is_multi: false,
        total_length: huge_piece,
        private: false,
    };
    let v2 = V2Info {
        meta_version: Some(2),
        files: vec![metadata::V2FileEntry {
            path: PathBuf::from("big.bin"),
            length: huge_piece,
            pieces_root: Some([1; 32]),
        }],
        piece_layers: BTreeMap::new(),
    };
    assert!(Bep52::new([0x99; 32], &info, &v2).is_none());

    // A piece count just above the cap is refused before the per-piece map.
    let piece_length = metadata::V2_BLOCK_SIZE as u64;
    let length = (metadata::MAX_PIECE_COUNT + 1) * piece_length;
    let info = TorrentInfo {
        name: "many.bin".to_string(),
        piece_length,
        pieces: Vec::new(),
        files: vec![metadata::FileEntry {
            path: PathBuf::from("many.bin"),
            length,
            padding: false,
        }],
        is_multi: false,
        total_length: length,
        private: false,
    };
    let v2 = V2Info {
        meta_version: Some(2),
        files: vec![metadata::V2FileEntry {
            path: PathBuf::from("many.bin"),
            length,
            pieces_root: Some([1; 32]),
        }],
        piece_layers: BTreeMap::new(),
    };
    assert!(Bep52::new([0x99; 32], &info, &v2).is_none());
}

#[test]
fn v2_only_uses_the_truncated_hash_for_discovery() {
    let full = [0x5au8; 32];
    let truncated = handshake::truncate_sha256(&full);
    // v2-only magnets and torrents discover peers with the truncated hash.
    assert!(is_v2_only(&truncated, Some(&full)));
    // A hybrid keeps its SHA-1 hash and stays on the v1 path.
    assert!(!is_v2_only(&[0x11; 20], Some(&full)));
    // Without a v2 hash there is nothing to choose.
    assert!(!is_v2_only(&truncated, None));
}

#[test]
fn v2_piece_hashes_verify_against_piece_layers() {
    use crate::bencode::Value;

    // Two pieces of two 16 KiB leaves each.
    let piece_length = 2 * metadata::V2_BLOCK_SIZE as u64;
    let blocks: Vec<Vec<u8>> = [0x11u8, 0x22, 0x33, 0x44]
        .iter()
        .map(|byte| vec![*byte; metadata::V2_BLOCK_SIZE])
        .collect();
    let root_of = |left: [u8; 32], right: [u8; 32]| {
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(&left);
        pair[32..].copy_from_slice(&right);
        metadata::sha256(&pair)
    };
    let leaf = |block: &[u8]| metadata::sha256(block);
    let piece0 = root_of(leaf(&blocks[0]), leaf(&blocks[1]));
    let piece1 = root_of(leaf(&blocks[2]), leaf(&blocks[3]));
    let file_root = root_of(piece0, piece1);

    let info_value = Value::dict([
        ("name", Value::text("v2.bin")),
        ("piece length", Value::int(piece_length as i64)),
        ("meta version", Value::int(2)),
        (
            "file tree",
            Value::dict([(
                "v2.bin",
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
    let encoded = bencode::encode_to_vec(&info_value);
    let info = metadata::parse_info(&encoded).unwrap();
    let mut layers = BTreeMap::new();
    layers.insert(file_root, vec![piece0, piece1]);
    let v2_info = metadata::parse_info_v2_with_layers(&encoded, Some(&layers))
        .unwrap()
        .unwrap();
    let bep = Bep52::new([0x99; 32], &info, &v2_info).unwrap();

    // A selection is only allowed when every wanted piece has a layer hash:
    // without layers the final root check (which a selection disables) is the
    // only verification left.
    let wanted = bits(&[true, true]);
    assert!(selection_is_verifiable(
        &wanted,
        false,
        None,
        Some(&bep),
        true
    ));
    let mut without_layers = v2_info.clone();
    without_layers.piece_layers.clear();
    let unproven = Bep52::new([0x99; 32], &info, &without_layers).unwrap();
    assert!(!selection_is_verifiable(
        &wanted,
        false,
        None,
        Some(&unproven),
        true
    ));

    let entry0 = bep.pieces[0].as_ref().unwrap();
    let entry1 = bep.pieces[1].as_ref().unwrap();
    assert_eq!(entry0.expected(&bep.layers), Some(piece0));
    assert!(verify_v2_piece(
        entry0,
        &bep.layers,
        &[blocks[0].clone(), blocks[1].clone()].concat()
    ));
    assert!(verify_v2_piece(
        entry1,
        &bep.layers,
        &[blocks[2].clone(), blocks[3].clone()].concat()
    ));

    // A corrupted byte no longer matches the piece layer.
    let mut corrupt = [blocks[0].clone(), blocks[1].clone()].concat();
    corrupt[0] ^= 0xff;
    assert!(!verify_v2_piece(entry0, &bep.layers, &corrupt));
}

/// A v2-only download with one file of full 16 KiB pieces, no piece
/// layers and real storage, so piece proofs have to come from the peer.
struct V2Fixture {
    shared: Arc<Shared>,
    data: Vec<Vec<u8>>,
    hashes: Vec<[u8; 32]>,
    directory: PathBuf,
}

/// Build a [`V2Fixture`] where `wanted` selects the pieces to download.
fn v2_fixture(label: &str, piece_count: usize, wanted: &[bool]) -> V2Fixture {
    v2_fixture_with(
        label,
        piece_count,
        wanted,
        true,
        BTreeMap::new(),
        Vec::new(),
    )
}

/// Build a [`V2Fixture`] with explicit v2 layers and optional v1 hashes.
///
/// `v2_only` chooses whether pieces are checked against the v2 tree alone or
/// (as in a hybrid torrent) against both the v1 hashes and the v2 tree.
fn v2_fixture_with(
    label: &str,
    piece_count: usize,
    wanted: &[bool],
    v2_only: bool,
    layers: BTreeMap<[u8; 32], Vec<[u8; 32]>>,
    pieces: Vec<[u8; 20]>,
) -> V2Fixture {
    let piece_length = metadata::V2_BLOCK_SIZE as u64;
    let data: Vec<Vec<u8>> = (0..piece_count)
        .map(|index| vec![0x10 + index as u8; piece_length as usize])
        .collect();
    let hashes: Vec<[u8; 32]> = data.iter().map(|piece| metadata::sha256(piece)).collect();
    let root = metadata::merkle_root_v2(&hashes);
    let total_length = piece_length * piece_count as u64;
    let path = PathBuf::from(format!("{label}.bin"));
    let info = TorrentInfo {
        name: label.to_string(),
        piece_length,
        pieces: pieces.clone(),
        files: vec![metadata::FileEntry {
            path: path.clone(),
            length: total_length,
            padding: false,
        }],
        is_multi: false,
        total_length,
        private: false,
    };
    let v2_info = V2Info {
        meta_version: Some(2),
        files: vec![metadata::V2FileEntry {
            path: path.clone(),
            length: total_length,
            pieces_root: Some(root),
        }],
        piece_layers: layers.clone(),
    };
    let bep = Bep52::new([0x99; 32], &info, &v2_info).expect("v2 piece mapping");

    let directory =
        std::env::temp_dir().join(format!("rebound-hash-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let storage = Storage::create(&directory.join(&path), &info).unwrap();

    let mut wanted_bits = Bitfield::new(piece_count);
    for (index, flag) in wanted.iter().enumerate() {
        if *flag {
            wanted_bits.set(index);
        }
    }
    let queue: VecDeque<u32> = (0..piece_count as u32)
        .filter(|index| wanted_bits.get(*index as usize))
        .collect();
    let remaining = queue.len();
    let has_piece_hashes = !pieces.is_empty();
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [1; 20],
        private: false,
        info_hash_v2: Some([0x99; 32]),
        v2_only,
        v2_pieces: bep.pieces,
        v2_layers: layers,
        v2_leaves: Some(Mutex::new(vec![None; piece_count])),
        pieces,
        has_piece_hashes,
        merkle_root: None,
        merkle_leaves: None,
        piece_length,
        total_length,
        num_pieces: piece_count,
        wanted: wanted_bits,
        have: Mutex::new(Bitfield::new(piece_count)),
        servable: all_pieces(piece_count),
        availability: Mutex::new(vec![0; piece_count]),
        queue: Mutex::new(queue),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(remaining),
        finished: AtomicBool::new(remaining == 0),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });
    V2Fixture {
        shared,
        data,
        hashes,
        directory,
    }
}

/// Run one `run_peer` session in a thread, returning the connected socket.
fn spawn_run_peer(
    shared: &Arc<Shared>,
    keep_alive: bool,
) -> (std::net::TcpStream, thread::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let shared = Arc::clone(shared);
    let handle = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut stream = PeerStream::Plain(socket);
        let mut peer_has = None;
        let pool = PeerPool::new(&[], Duration::from_millis(10));
        let choke = ChokeManager::new();
        choke.register(1);
        run_peer(
            &mut stream,
            &shared,
            &pool,
            &choke,
            1,
            address,
            &mut peer_has,
            keep_alive,
            true,
            false,
            None,
        )
    });
    let socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    (socket, handle)
}

/// Play the peer side of a session: announce `pieces`, answer block
/// requests from `piece_data`, and let `on_hash` answer hash requests.
///
/// `on_hash` returns whether the connection should stay open. Returns the
/// piece indices that were requested.
fn fake_peer(
    mut socket: std::net::TcpStream,
    pieces: &[bool],
    piece_data: impl Fn(u32) -> Vec<u8>,
    mut on_hash: impl FnMut(&wire::HashRequestHeader, &mut std::net::TcpStream) -> bool,
) -> Vec<u32> {
    let mut requested = Vec::new();
    let mut writable = true;
    let mut wire_buf: Vec<u8> = Vec::new();
    loop {
        match wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() {
            Some(wire::Message::Interested) => break,
            Some(_) => {}
            None => return requested,
        }
    }
    let mut bitfield = Bitfield::new(pieces.len());
    for (index, flag) in pieces.iter().enumerate() {
        if *flag {
            bitfield.set(index);
        }
    }
    // Announce the bitfield before unchoking: the client must know what
    // this peer has before it starts claiming pieces.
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
                requested.push(index);
                let data = piece_data(index);
                let start = begin as usize;
                let end = (start + length as usize).min(data.len());
                let block = data
                    .get(start..end)
                    .map(|bytes| bytes.to_vec())
                    .unwrap_or_default();
                if writable {
                    let written = wire::write_message(
                        &mut socket,
                        &wire::Message::Piece {
                            index,
                            begin,
                            data: block,
                        },
                    );
                    if written.is_err() {
                        // The client stopped reading; keep draining until
                        // it closes instead of resetting the connection.
                        writable = false;
                    }
                }
            }
            Ok(Some(wire::Message::HashRequest(header))) => {
                if !on_hash(&header, &mut socket) {
                    return requested;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return requested,
        }
    }
}

/// A valid `hashes` reply proving `piece` against the file's piece layer.
fn piece_hash_reply(
    header: &wire::HashRequestHeader,
    layer: &[[u8; 32]],
    piece: usize,
) -> wire::Message {
    let aligned = piece & !1;
    let proof = metadata::merkle_proof_v2(layer, piece).expect("piece in the layer");
    // The first proof hash is the piece-layer sibling, which is the zero
    // padding hash when the layer has an odd number of entries.
    let mut hashes = vec![layer.get(aligned).copied().unwrap_or([0u8; 32])];
    if header.length == 2 {
        hashes.push(layer.get(aligned + 1).copied().unwrap_or(proof[0]));
    }
    hashes.extend_from_slice(&proof[1..]);
    wire::Message::Hashes {
        header: *header,
        hashes,
    }
}

/// Corrupt the sibling hash of a `hashes` reply for `offset` in its pair.
fn corrupt_hash_reply(message: wire::Message, offset: usize) -> wire::Message {
    match message {
        wire::Message::Hashes { header, mut hashes } => {
            if let Some(sibling) = hashes.get_mut(1 - offset) {
                *sibling = [0xee; 32];
            }
            wire::Message::Hashes { header, hashes }
        }
        other => other,
    }
}

#[test]
fn hash_exchange_accepts_a_valid_proof() {
    let fixture = v2_fixture("valid", 2, &[true, false]);
    let (socket, peer) = spawn_run_peer(&fixture.shared, false);
    let data = fixture.data.clone();
    let hashes = fixture.hashes.clone();
    let mut requests = 0usize;
    fake_peer(
        socket,
        &[true, false],
        |index| data[index as usize].clone(),
        |header, socket| {
            let piece = requests;
            requests += 1;
            assert_eq!(piece, 0, "only the wanted piece is requested");
            wire::write_message(socket, &piece_hash_reply(header, &hashes, piece)).unwrap();
            true
        },
    );
    assert_eq!(requests, 1, "the piece proof is requested once");
    assert!(peer.join().unwrap().is_ok());
    assert!(fixture.shared.have.lock().unwrap().get(0));
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn hash_exchange_requests_the_padding_node_of_an_odd_layer() {
    // Three pieces make a four-node padded tree. BEP 52 forbids length one,
    // so the last piece is requested together with its zero padding sibling.
    let fixture = v2_fixture("odd", 3, &[false, false, true]);
    let (socket, peer) = spawn_run_peer(&fixture.shared, false);
    let data = fixture.data.clone();
    let hashes = fixture.hashes.clone();
    let mut requests = 0usize;
    fake_peer(
        socket,
        &[false, false, true],
        |index| data[index as usize].clone(),
        |header, socket| {
            requests += 1;
            assert_eq!(header.index, 2);
            assert_eq!(header.length, 2, "the padding node is requested too");
            let reply = piece_hash_reply(header, &hashes, 2);
            // The padded layer has a zero second hash.
            if let wire::Message::Hashes { hashes, .. } = &reply {
                assert_eq!(hashes[1], [0u8; 32]);
            }
            wire::write_message(socket, &reply).unwrap();
            true
        },
    );
    assert_eq!(requests, 1);
    assert!(peer.join().unwrap().is_ok());
    assert!(fixture.shared.have.lock().unwrap().get(2));
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn hash_exchange_rejects_an_invalid_proof_and_requeues() {
    let fixture = v2_fixture("invalid", 2, &[true, false]);
    let (socket, peer) = spawn_run_peer(&fixture.shared, false);
    let data = fixture.data.clone();
    let hashes = fixture.hashes.clone();
    let mut requests = 0usize;
    fake_peer(
        socket,
        &[true, false],
        |index| data[index as usize].clone(),
        |header, socket| {
            requests += 1;
            if requests == 1 {
                let reply = corrupt_hash_reply(piece_hash_reply(header, &hashes, 0), 0);
                wire::write_message(socket, &reply).unwrap();
                // Half-close instead of dropping the socket: the client
                // must still receive the bad proof, then sees EOF and
                // gives up. Later requests are only drained.
                let _ = socket.shutdown(std::net::Shutdown::Write);
            }
            true
        },
    );
    // The peer half-closed after the bad proof, so the session ends with
    // an error.
    let _ = peer.join().unwrap();
    let shared = &fixture.shared;
    assert!(requests >= 1);
    assert!(!shared.have.lock().unwrap().get(0));
    assert!(shared.queue.lock().unwrap().contains(&0));
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn v2_seeding_serves_pieces_from_the_have_bitfield() {
    let fixture = v2_fixture("seed", 2, &[true, true]);
    {
        let mut storage = fixture.shared.storage.lock().unwrap();
        for (index, piece) in fixture.data.iter().enumerate() {
            storage
                .write_at(index as u64 * metadata::V2_BLOCK_SIZE as u64, piece)
                .unwrap();
        }
        storage.flush().unwrap();
    }
    {
        let mut have = fixture.shared.have.lock().unwrap();
        have.set(0);
        have.set(1);
    }
    fixture.shared.queue.lock().unwrap().clear();
    fixture.shared.remaining.store(0, Ordering::Relaxed);
    fixture.shared.finished.store(true, Ordering::Relaxed);

    let (mut socket, peer) = spawn_run_peer(&fixture.shared, true);
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    wire::write_message(&mut socket, &wire::Message::Interested).unwrap();
    wire::write_message(
        &mut socket,
        &wire::Message::Request {
            index: 1,
            begin: 0,
            length: metadata::V2_BLOCK_SIZE as u32,
        },
    )
    .unwrap();

    let mut served = None;
    let mut wire_buf: Vec<u8> = Vec::new();
    while served.is_none() {
        match wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap()
        {
            wire::Message::Piece { index, begin, data } => {
                assert_eq!((index, begin), (1, 0));
                served = Some(data);
            }
            wire::Message::Choke
            | wire::Message::Unchoke
            | wire::Message::Bitfield(_)
            | wire::Message::HaveAll
            | wire::Message::HaveNone
            | wire::Message::Extended { .. }
            | wire::Message::Have(_)
            | wire::Message::KeepAlive => {}
            other => panic!("unexpected message {other:?}"),
        }
    }
    assert_eq!(served.unwrap(), fixture.data[1]);
    drop(socket);
    let _ = peer.join().unwrap();
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

/// A header covering the adjacent pair starting at `pair * 2`.
fn pair_header(pair: u32) -> wire::HashRequestHeader {
    wire::HashRequestHeader {
        pieces_root: [pair as u8; 32],
        base_layer: 0,
        index: pair * 2,
        length: 2,
        proof_layers: 1,
    }
}

/// A pending hash item for `piece`; adjacent pieces share a header.
fn pending_hash_item(piece: u32) -> HashPending {
    let header = pair_header(piece / 2);
    HashPending {
        piece,
        data: vec![piece as u8; metadata::V2_BLOCK_SIZE],
        entry: V2Piece {
            root: header.pieces_root,
            file_piece: piece as usize,
            file_offset: 0,
            file_length: metadata::V2_BLOCK_SIZE as u64,
            leaves: 1,
            layer_nodes: 4,
            layer_size: 64,
        },
        header,
        offset: (piece % 2) as usize,
    }
}

/// Hash request headers written to `bytes`, in order.
fn hash_requests(bytes: &[u8]) -> Vec<wire::HashRequestHeader> {
    let mut cursor = std::io::Cursor::new(bytes);
    let mut wire_buf: Vec<u8> = Vec::new();
    let mut headers = Vec::new();
    while let Some(message) = wire::read_message_buf(&mut cursor, &mut wire_buf).unwrap() {
        if let wire::Message::HashRequest(header) = message {
            headers.push(header);
        }
    }
    headers
}

/// A writer whose peer has already closed the connection.
struct ClosedWriter;

impl Write for ClosedWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "peer closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Join a session thread, failing the test if it does not finish in time.
fn join_within(handle: thread::JoinHandle<io::Result<()>>, timeout: Duration) -> io::Result<()> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(handle.join());
    });
    receiver
        .recv_timeout(timeout)
        .expect("session did not finish within the deadline")
        .unwrap()
}

#[test]
fn hash_request_window_obeys_its_limits_and_shares_headers() {
    let mut pending = VecDeque::new();
    let mut waiting = VecDeque::new();
    let mut out = Vec::new();

    // Adjacent pieces share a header: only the first one is sent.
    assert!(
        queue_hash_request(&mut out, &mut pending, &mut waiting, pending_hash_item(0)).unwrap()
    );
    assert!(
        queue_hash_request(&mut out, &mut pending, &mut waiting, pending_hash_item(1)).unwrap()
    );
    assert_eq!(pending.len(), 1);
    assert_eq!(waiting.len(), 1);

    // Four distinct headers fit the request window.
    for piece in [2, 4, 6] {
        assert!(queue_hash_request(
            &mut out,
            &mut pending,
            &mut waiting,
            pending_hash_item(piece)
        )
        .unwrap());
    }
    assert_eq!(pending.len(), HASH_REQUEST_WINDOW);

    // Park pieces sharing in-flight headers, then distinct ones, up to the
    // waiting limit.
    for piece in [3, 5, 7, 8, 10, 12, 14] {
        assert!(queue_hash_request(
            &mut out,
            &mut pending,
            &mut waiting,
            pending_hash_item(piece)
        )
        .unwrap());
    }
    assert_eq!(waiting.len(), HASH_WAITING_LIMIT);

    // Both bounds are full now: the caller has to requeue instead.
    assert!(
        !queue_hash_request(&mut out, &mut pending, &mut waiting, pending_hash_item(16)).unwrap()
    );

    // Exactly one wire request per distinct header, none for shared ones.
    let sent = hash_requests(&out);
    assert_eq!(sent.len(), HASH_REQUEST_WINDOW);
    for (index, header) in sent.iter().enumerate() {
        assert_eq!(*header, pair_header(index as u32));
    }

    // A reply settles every piece sharing its header and frees a slot.
    let matched = take_hash_requests(&mut pending, &mut waiting, &pair_header(0));
    let mut pieces: Vec<u32> = matched.iter().map(|item| item.piece).collect();
    pieces.sort_unstable();
    assert_eq!(pieces, vec![0, 1]);
    assert_eq!(pending.len(), HASH_REQUEST_WINDOW - 1);

    let before = out.len();
    flush_hash_requests(&mut out, &mut pending, &mut waiting).unwrap();
    assert_eq!(pending.len(), HASH_REQUEST_WINDOW);
    assert_eq!(
        waiting.len(),
        HASH_WAITING_LIMIT - 2,
        "one parked piece was taken, one was just sent"
    );
    let flushed = hash_requests(&out[before..]);
    assert_eq!(flushed.len(), 1);
    assert_eq!(
        flushed[0],
        pair_header(4),
        "a parked distinct header is sent"
    );

    // An unknown header matches nothing.
    assert!(take_hash_requests(&mut pending, &mut waiting, &pair_header(99)).is_empty());
}

#[test]
fn hash_window_never_queues_the_same_piece_twice() {
    let mut pending = VecDeque::new();
    let mut waiting = VecDeque::new();
    let mut out = Vec::new();

    // A second copy of a piece already awaiting its proof is dropped: the
    // existing entry settles it, so it cannot complete or requeue twice.
    assert!(
        queue_hash_request(&mut out, &mut pending, &mut waiting, pending_hash_item(0)).unwrap()
    );
    assert!(
        queue_hash_request(&mut out, &mut pending, &mut waiting, pending_hash_item(0)).unwrap()
    );
    assert_eq!(pending.len() + waiting.len(), 1);
    assert_eq!(hash_requests(&out).len(), 1);
}

#[test]
fn hash_window_stress_settles_every_piece_exactly_once() {
    const TOTAL: u32 = 40;
    let mut pending = VecDeque::new();
    let mut waiting = VecDeque::new();
    let mut rejected = BTreeSet::new();
    let mut backlog: VecDeque<u32> = (0..TOTAL).collect();
    let mut settled: BTreeMap<u32, &'static str> = BTreeMap::new();
    let mut out = Vec::new();
    let mut steps = 0usize;

    while settled.len() < TOTAL as usize {
        // Feed the window from the backlog, keeping pieces that do not fit.
        for _ in 0..backlog.len() {
            let piece = backlog.pop_front().unwrap();
            let accepted = queue_hash_request(
                &mut out,
                &mut pending,
                &mut waiting,
                pending_hash_item(piece),
            )
            .unwrap();
            if !accepted {
                backlog.push_back(piece);
            }
        }

        // Answer one outstanding request, varying the position so replies
        // arrive out of order.
        assert!(
            !pending.is_empty(),
            "a full backlog leaves something outstanding"
        );
        let position = if steps.is_multiple_of(3) {
            pending.len() - 1
        } else {
            steps % pending.len()
        };
        let header = pending[position].header;
        let reject = (header.index / 2) % 3 == 0;
        let items = take_hash_requests(&mut pending, &mut waiting, &header);
        assert!(!items.is_empty());
        for item in items {
            let outcome = if reject { "requeued" } else { "verified" };
            assert!(
                settled.insert(item.piece, outcome).is_none(),
                "piece {} settled twice",
                item.piece
            );
            if reject {
                note_hash_rejected(&mut rejected, item.piece);
            }
        }
        flush_hash_requests(&mut out, &mut pending, &mut waiting).unwrap();

        assert!(pending.len() <= HASH_REQUEST_WINDOW);
        assert!(waiting.len() <= HASH_WAITING_LIMIT);
        assert!(rejected.len() <= HASH_REJECTED_LIMIT);
        steps += 1;
        assert!(steps < 10_000, "hash window made no progress");
    }

    assert_eq!(settled.len(), TOTAL as usize);
    // Headers 0, 3, 6, 9, 12, 15 and 18 are rejected, two pieces each.
    assert_eq!(
        settled
            .values()
            .filter(|outcome| **outcome == "verified")
            .count(),
        TOTAL as usize - 14
    );
    assert!(pending.is_empty() && waiting.is_empty());
    // Every shared header was requested exactly once.
    let sent = hash_requests(&out);
    assert_eq!(sent.len(), (TOTAL / 2) as usize);
    let pairs: BTreeSet<u32> = sent.iter().map(|header| header.index / 2).collect();
    assert_eq!(pairs.len(), (TOTAL / 2) as usize);
}

#[test]
fn hash_request_write_error_parks_the_piece_for_cleanup() {
    let mut pending = VecDeque::new();
    let mut waiting = VecDeque::new();

    // The request could not be written: the item stays queued so the
    // connection cleanup can requeue its piece exactly once.
    assert!(queue_hash_request(
        &mut ClosedWriter,
        &mut pending,
        &mut waiting,
        pending_hash_item(0)
    )
    .is_err());
    assert!(pending.is_empty());
    assert_eq!(waiting.front().map(|item| item.piece), Some(0));

    // A flush failure keeps the item too.
    waiting.clear();
    waiting.push_back(pending_hash_item(2));
    assert!(flush_hash_requests(&mut ClosedWriter, &mut pending, &mut waiting).is_err());
    assert_eq!(waiting.front().map(|item| item.piece), Some(2));
}

#[test]
fn hash_rejected_memory_is_bounded() {
    let mut rejected = BTreeSet::new();
    for piece in 0..(HASH_REJECTED_LIMIT as u32 + 100) {
        note_hash_rejected(&mut rejected, piece);
    }
    assert_eq!(rejected.len(), HASH_REJECTED_LIMIT);
    assert!(rejected.contains(&0));
    assert!(!rejected.contains(&(HASH_REJECTED_LIMIT as u32 + 99)));
}

/// Peer that serves blocks and answers hash requests newest-first, flushing
/// anything held after an idle poll so the exchange can never deadlock.
fn reordering_peer(
    socket: std::net::TcpStream,
    pieces: &[bool],
    piece_data: impl Fn(u32) -> Vec<u8>,
    on_hash: impl Fn(&wire::HashRequestHeader) -> wire::Message,
) {
    let mut stream = PeerStream::Plain(socket);
    let mut wire_buf: Vec<u8> = Vec::new();
    loop {
        match wire::read_message_buf(&mut stream, &mut wire_buf).unwrap() {
            Some(wire::Message::Interested) => break,
            Some(_) => {}
            None => return,
        }
    }
    let mut bitfield = Bitfield::new(pieces.len());
    for (index, flag) in pieces.iter().enumerate() {
        if *flag {
            bitfield.set(index);
        }
    }
    wire::write_message(
        &mut stream,
        &wire::Message::Bitfield(bitfield.as_bytes().to_vec()),
    )
    .unwrap();
    wire::write_message(&mut stream, &wire::Message::Unchoke).unwrap();

    let mut held: Vec<wire::HashRequestHeader> = Vec::new();
    let flush = |held: &mut Vec<wire::HashRequestHeader>, stream: &mut PeerStream| {
        // Answer the newest request first: replies arrive out of order.
        for header in held.drain(..).rev() {
            wire::write_message(stream, &on_hash(&header)).unwrap();
        }
    };
    loop {
        match read_message_prompt(&mut stream, Duration::from_millis(200), &mut wire_buf) {
            Ok(PromptRead::Message(wire::Message::Request {
                index,
                begin,
                length,
            })) => {
                let data = piece_data(index);
                let start = begin as usize;
                let end = (start + length as usize).min(data.len());
                let block = data
                    .get(start..end)
                    .map(|bytes| bytes.to_vec())
                    .unwrap_or_default();
                wire::write_message(
                    &mut stream,
                    &wire::Message::Piece {
                        index,
                        begin,
                        data: block,
                    },
                )
                .unwrap();
            }
            Ok(PromptRead::Message(wire::Message::HashRequest(header))) => {
                held.push(header);
                if held.len() >= 2 {
                    flush(&mut held, &mut stream);
                }
            }
            Ok(PromptRead::Message(_)) => {}
            Ok(PromptRead::Idle) => flush(&mut held, &mut stream),
            Ok(PromptRead::Closed) | Err(_) => return,
        }
    }
}

#[test]
fn many_pieces_with_out_of_order_hash_replies_all_complete() {
    let fixture = v2_fixture("reorder", 32, &[true; 32]);
    let (socket, peer) = spawn_run_peer(&fixture.shared, false);
    let data = fixture.data.clone();
    let hashes = fixture.hashes.clone();
    reordering_peer(
        socket,
        &[true; 32],
        |index| data[index as usize].clone(),
        |header| piece_hash_reply(header, &hashes, header.index as usize),
    );
    join_within(peer, Duration::from_secs(10)).unwrap();
    let have = fixture.shared.have.lock().unwrap();
    for piece in 0..32 {
        assert!(have.get(piece), "piece {piece} was never verified");
    }
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn peer_close_with_hash_requests_in_flight_requeues_each_piece_once() {
    let fixture = v2_fixture("close", 64, &[true; 64]);
    let (socket, peer) = spawn_run_peer(&fixture.shared, false);
    let data = fixture.data.clone();
    let mut hash_requests = 0usize;
    fake_peer(
        socket,
        &[true; 64],
        |index| data[index as usize].clone(),
        |_header, _socket| {
            hash_requests += 1;
            // Drop the connection while several proofs are outstanding.
            hash_requests < 3
        },
    );
    let result = join_within(peer, Duration::from_secs(10));
    assert!(result.is_err(), "closing mid-exchange ends the session");

    let shared = &fixture.shared;
    let have = shared.have.lock().unwrap().clone();
    let queue = shared.queue.lock().unwrap().clone();
    for piece in 0..64u32 {
        let queued = queue.iter().filter(|&&entry| entry == piece).count();
        assert!(!have.get(piece as usize), "no proof arrived for {piece}");
        assert_eq!(queued, 1, "piece {piece} must be requeued exactly once");
    }
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

#[test]
fn hash_reject_requeues_without_dropping_the_connection() {
    // Enough pieces that endgame duplication stays off while the exchange
    // runs; only piece 0 is announced at first.
    let fixture = v2_fixture("reject", 8, &[true; 8]);
    let (socket, peer) = spawn_run_peer(&fixture.shared, false);
    let data = fixture.data.clone();
    let hashes = fixture.hashes.clone();
    let mut requests = 0usize;
    fake_peer(
        socket,
        &[true, false, false, false, false, false, false, false],
        |index| data[index as usize].clone(),
        |header, socket| {
            requests += 1;
            if requests == 1 {
                wire::write_message(socket, &wire::Message::HashReject(*header)).unwrap();
                // The connection must remain usable: announce a second
                // piece and let it be downloaded over the same socket.
                wire::write_message(socket, &wire::Message::Have(1)).unwrap();
            } else if requests == 2 {
                wire::write_message(socket, &piece_hash_reply(header, &hashes, 1)).unwrap();
                // Half-close so the client still reads the reply; the peer
                // side keeps draining until the client closes too.
                let _ = socket.shutdown(std::net::Shutdown::Write);
            }
            true
        },
    );
    let _ = peer.join().unwrap();
    assert!(requests >= 2, "the rejected header is not requested again");
    let shared = &fixture.shared;
    let have0 = shared.have.lock().unwrap().get(0);
    let have1 = shared.have.lock().unwrap().get(1);
    assert!(!have0);
    assert!(have1);
    std::fs::remove_dir_all(&fixture.directory).unwrap();
}

/// A v2 download with one file of `piece_count` pieces, real storage and the
/// selected pieces written to disk, for exercising the serving side.
struct ServingFixture {
    shared: Arc<Shared>,
    root: [u8; 32],
    directory: PathBuf,
}

impl ServingFixture {
    fn new(
        label: &str,
        piece_length: u64,
        piece_count: usize,
        layers: bool,
        have: &[bool],
    ) -> Self {
        let leaves = (piece_length / metadata::V2_BLOCK_SIZE as u64) as usize;
        let data: Vec<Vec<u8>> = (0..piece_count)
            .map(|index| vec![0x10u8.wrapping_add(index as u8); piece_length as usize])
            .collect();
        let piece_hashes: Vec<[u8; 32]> = data
            .iter()
            .map(|piece| metadata::v2_piece_hash(piece, piece.len(), leaves))
            .collect();
        let root = metadata::merkle_root_v2(&piece_hashes);
        let total_length = piece_length * piece_count as u64;
        let path = PathBuf::from(format!("serving-{label}.bin"));
        let info = TorrentInfo {
            name: label.to_string(),
            piece_length,
            pieces: Vec::new(),
            files: vec![metadata::FileEntry {
                path: path.clone(),
                length: total_length,
                padding: false,
            }],
            is_multi: false,
            total_length,
            private: false,
        };
        let v2_info = V2Info {
            meta_version: Some(2),
            files: vec![metadata::V2FileEntry {
                path: path.clone(),
                length: total_length,
                pieces_root: Some(root),
            }],
            piece_layers: if layers {
                BTreeMap::from([(root, piece_hashes.clone())])
            } else {
                BTreeMap::new()
            },
        };
        let bep = Bep52::new([0x99; 32], &info, &v2_info).expect("v2 piece mapping");

        let directory =
            std::env::temp_dir().join(format!("rebound-serve-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let mut storage = Storage::create(&directory.join(&path), &info).unwrap();
        let mut have_bits = Bitfield::new(piece_count);
        let mut recorded = vec![None; piece_count];
        for (index, present) in have.iter().enumerate() {
            if *present {
                have_bits.set(index);
                recorded[index] = Some(piece_hashes[index]);
                storage
                    .write_at(index as u64 * piece_length, &data[index])
                    .unwrap();
            }
        }
        storage.flush().unwrap();
        let now = Instant::now();
        let shared = Arc::new(Shared {
            info_hash: [1; 20],
            private: false,
            info_hash_v2: Some([0x99; 32]),
            v2_only: true,
            v2_pieces: bep.pieces,
            v2_layers: v2_info.piece_layers,
            v2_leaves: Some(Mutex::new(recorded)),
            pieces: Vec::new(),
            has_piece_hashes: false,
            merkle_root: None,
            merkle_leaves: None,
            piece_length,
            total_length,
            num_pieces: piece_count,
            wanted: Bitfield::new(piece_count),
            have: Mutex::new(have_bits),
            servable: all_pieces(piece_count),
            availability: Mutex::new(vec![0; piece_count]),
            queue: Mutex::new(VecDeque::new()),
            storage: Mutex::new(storage),
            downloaded: AtomicU64::new(0),
            initial_downloaded: 0,
            started: now,
            speed: Mutex::new(SpeedMeter::new(now, 0)),
            remaining: AtomicUsize::new(0),
            finished: AtomicBool::new(false),
            last_report: Mutex::new(now),
            last_progress: Mutex::new(now),
            claimed: Mutex::new(BTreeMap::new()),
            super_seed: None,
        });
        Self {
            shared,
            root,
            directory,
        }
    }

    fn cleanup(self) {
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn hash_header(
    root: [u8; 32],
    base_layer: u32,
    index: u32,
    length: u32,
    proof_layers: u32,
) -> wire::HashRequestHeader {
    wire::HashRequestHeader {
        pieces_root: root,
        base_layer,
        index,
        length,
        proof_layers,
    }
}

/// Check that a served reply is a complete proof of `header`'s range.
fn assert_valid_served(
    fixture: &ServingFixture,
    header: wire::HashRequestHeader,
    hashes: &[[u8; 32]],
) {
    let depth = header.length.trailing_zeros();
    let uncles = if header.proof_layers >= depth {
        (header.proof_layers - depth + 1) as usize
    } else {
        0
    };
    assert_eq!(hashes.len(), header.length as usize + uncles);
    let range_root = metadata::merkle_root_v2(&hashes[..header.length as usize]);
    let position = header.index as usize / header.length as usize;
    assert!(
        metadata::verify_merkle_proof_v2(
            range_root,
            position,
            &hashes[header.length as usize..],
            fixture.root,
        ),
        "served reply does not prove the range to the file root"
    );
}

#[test]
fn serving_leaf_layer_reads_the_piece_from_disk() {
    // Four pieces of four leaves each; only piece 0 is on disk. Proof layers
    // above the first uncle come from the torrent's piece layer.
    let fixture = ServingFixture::new(
        "leaf",
        4 * metadata::V2_BLOCK_SIZE as u64,
        4,
        true,
        &[true, false, false, false],
    );
    let header = hash_header(fixture.root, 0, 0, 2, 3);
    let hashes = hash_reply(&fixture.shared, &header).expect("leaf request is served");
    assert_eq!(
        hashes[0],
        metadata::sha256(&vec![0x10; metadata::V2_BLOCK_SIZE])
    );
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}

#[test]
fn serving_leaf_layer_spans_pieces_on_disk() {
    let fixture = ServingFixture::new(
        "leaf-span",
        4 * metadata::V2_BLOCK_SIZE as u64,
        4,
        true,
        &[true, true, false, false],
    );
    // Eight leaves cover pieces 0 and 1; the one uncle subtree is pieces 2-3.
    let header = hash_header(fixture.root, 0, 0, 8, 3);
    let hashes = hash_reply(&fixture.shared, &header).expect("multi-piece leaf range is served");
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}

#[test]
fn serving_leaf_layer_rejects_a_piece_we_do_not_have() {
    let fixture = ServingFixture::new(
        "leaf-missing",
        4 * metadata::V2_BLOCK_SIZE as u64,
        4,
        true,
        &[true, false, false, false],
    );
    // Leaves 4-5 belong to piece 1, which is not on disk.
    let header = hash_header(fixture.root, 0, 4, 2, 3);
    assert!(hash_reply(&fixture.shared, &header).is_none());
    // Without piece layers a proof whose uncle needs an unknown piece is
    // rejected too.
    let fixture_no_layers = ServingFixture::new(
        "leaf-no-layers",
        4 * metadata::V2_BLOCK_SIZE as u64,
        4,
        false,
        &[true, false, false, false],
    );
    let header = hash_header(fixture_no_layers.root, 0, 0, 2, 3);
    assert!(hash_reply(&fixture_no_layers.shared, &header).is_none());
    fixture.cleanup();
    fixture_no_layers.cleanup();
}

#[test]
fn serving_leaf_layer_works_for_a_single_piece_file() {
    let fixture = ServingFixture::new(
        "leaf-single",
        4 * metadata::V2_BLOCK_SIZE as u64,
        1,
        false,
        &[true],
    );
    let header = hash_header(fixture.root, 0, 0, 2, 1);
    let hashes = hash_reply(&fixture.shared, &header).expect("single-piece leaf request is served");
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}

#[test]
fn leaf_hashes_use_each_positions_own_file_offset() {
    let block = metadata::V2_BLOCK_SIZE;
    let piece_length = 4 * block as u64;
    // The first file is one full piece plus a short tail; a second file
    // follows after the alignment padding.
    let a_length = piece_length + 100;
    let b_length = piece_length;
    let a_data: Vec<u8> = (0..a_length as usize)
        .map(|index| (index % 251) as u8)
        .collect();
    let b_data: Vec<u8> = (0..b_length as usize)
        .map(|index| (index % 241) as u8)
        .collect();
    let block_hash = |data: &[u8], index: usize| {
        let start = index * block;
        let end = (start + block).min(data.len());
        metadata::sha256(&data[start..end])
    };
    let a_leaves: Vec<[u8; 32]> = (0..(a_length as usize).div_ceil(block))
        .map(|index| block_hash(&a_data, index))
        .collect();
    let a_piece0 = metadata::merkle_root_v2(&a_leaves[..4]);
    // Piece 1 holds only the 100-byte tail; the remaining leaves are filler.
    let mut piece1_leaves = vec![[0u8; 32]; 4];
    piece1_leaves[0] = a_leaves[4];
    let a_piece1 = metadata::merkle_root_v2(&piece1_leaves);
    let a_root = metadata::merkle_root_v2(&[a_piece0, a_piece1]);
    let b_leaves: Vec<[u8; 32]> = (0..4).map(|index| block_hash(&b_data, index)).collect();
    let b_root = metadata::merkle_root_v2(&b_leaves);

    let padding = piece_length - a_length % piece_length;
    let info = TorrentInfo {
        name: "multi".to_string(),
        piece_length,
        pieces: Vec::new(),
        files: vec![
            metadata::FileEntry {
                path: PathBuf::from("a.bin"),
                length: a_length,
                padding: false,
            },
            metadata::FileEntry {
                path: PathBuf::from(".pad"),
                length: padding,
                padding: true,
            },
            metadata::FileEntry {
                path: PathBuf::from("b.bin"),
                length: b_length,
                padding: false,
            },
        ],
        is_multi: true,
        total_length: a_length + padding + b_length,
        private: false,
    };
    let v2_info = V2Info {
        meta_version: Some(2),
        files: vec![
            metadata::V2FileEntry {
                path: PathBuf::from("a.bin"),
                length: a_length,
                pieces_root: Some(a_root),
            },
            metadata::V2FileEntry {
                path: PathBuf::from("b.bin"),
                length: b_length,
                pieces_root: Some(b_root),
            },
        ],
        piece_layers: BTreeMap::from([(a_root, vec![a_piece0, a_piece1])]),
    };
    let bep = Bep52::new([0x99; 32], &info, &v2_info).expect("v2 piece mapping");
    // Three pieces: two of A, one of B.
    assert_eq!(bep.pieces.len(), 3);

    let directory = std::env::temp_dir().join(format!("rebound-offset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let mut storage = Storage::create(&directory, &info).unwrap();
    storage.write_at(0, &a_data).unwrap();
    storage.write_at(2 * piece_length, &b_data).unwrap();
    storage.flush().unwrap();

    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [1; 20],
        private: false,
        info_hash_v2: Some([0x99; 32]),
        v2_only: true,
        v2_pieces: bep.pieces,
        v2_layers: v2_info.piece_layers,
        v2_leaves: Some(Mutex::new(vec![
            Some(a_piece0),
            Some(a_piece1),
            Some(b_root),
        ])),
        pieces: Vec::new(),
        has_piece_hashes: false,
        merkle_root: None,
        merkle_leaves: None,
        piece_length,
        total_length: info.total_length,
        num_pieces: 3,
        wanted: all_pieces(3),
        have: Mutex::new(all_pieces(3)),
        servable: all_pieces(3),
        availability: Mutex::new(vec![0; 3]),
        queue: Mutex::new(VecDeque::new()),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(0),
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });

    // Leaves 4 and 5 are the first two leaves of A's second piece. Leaf 4
    // covers only the 100-byte tail, and leaf 5 is past the end of A.
    let header = hash_header(a_root, 0, 4, 2, 1);
    let hashes = hash_reply(&shared, &header).expect("leaf range is served");
    assert_eq!(
        hashes[0],
        metadata::sha256(&a_data[piece_length as usize..]),
        "the tail is hashed with its own offset, not the anchor's"
    );
    assert_eq!(hashes[1], [0u8; 32], "leaves past the file are zero filler");
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn serving_piece_layer_handles_the_maximum_length_and_proof_depth() {
    // 512 pieces of one leaf: the piece layer is exactly 512 wide.
    let fixture = ServingFixture::new("max", metadata::V2_BLOCK_SIZE as u64, 512, true, &[]);
    let max_length = hash_header(fixture.root, 0, 0, MAX_HASH_REQUEST_LENGTH, 8);
    let hashes = hash_reply(&fixture.shared, &max_length).expect("maximum length is served");
    assert_eq!(hashes.len(), MAX_HASH_REQUEST_LENGTH as usize);
    assert_valid_served(&fixture, max_length, &hashes);

    let max_proof = hash_header(fixture.root, 0, 0, 2, 8);
    let hashes = hash_reply(&fixture.shared, &max_proof).expect("maximum proof depth is served");
    assert_eq!(hashes.len(), 2 + 8);
    assert_valid_served(&fixture, max_proof, &hashes);
    fixture.cleanup();
}

#[test]
fn serving_an_intermediate_layer_below_the_piece_layer() {
    // Four pieces of four leaves each. Layer 1 sits between the 16 KiB leaves
    // and the piece layer, so its hashes come from disk while the uncle above
    // the piece layer comes from the torrent's piece layer.
    let fixture = ServingFixture::new(
        "mid-leaf",
        4 * metadata::V2_BLOCK_SIZE as u64,
        4,
        true,
        &[true, true, true, true],
    );
    let header = hash_header(fixture.root, 1, 0, 4, 2);
    let hashes = hash_reply(&fixture.shared, &header).expect("intermediate layer is served");
    assert_eq!(hashes.len(), 4 + 1);
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}

#[test]
fn serving_an_intermediate_layer_above_the_piece_layer() {
    // Sixteen pieces of four leaves each. Layer 3 is one layer above the piece
    // layer (layer 2), so every requested hash and uncle is a subtree of the
    // piece hashes.
    let fixture = ServingFixture::new(
        "mid-piece",
        4 * metadata::V2_BLOCK_SIZE as u64,
        16,
        true,
        &[],
    );
    let header = hash_header(fixture.root, 3, 0, 4, 2);
    let hashes = hash_reply(&fixture.shared, &header).expect("intermediate layer is served");
    assert_eq!(hashes.len(), 4 + 1);
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}

#[test]
fn serving_rejects_malformed_headers() {
    let fixture = ServingFixture::new("malformed", metadata::V2_BLOCK_SIZE as u64, 512, true, &[]);
    let root = fixture.root;
    let bad = [
        hash_header(root, 0, 0, 0, 0),
        hash_header(root, 0, 0, 1, 0),
        hash_header(root, 0, 0, 3, 0),
        hash_header(root, 0, 0, 6, 0),
        hash_header(root, 0, 0, MAX_HASH_REQUEST_LENGTH + 1, 0),
        hash_header(root, 0, 1, 2, 0),
        hash_header(root, 0, u32::MAX, 2, 0),
        // The root layer has a single node, so no range of length >= 2 fits.
        hash_header(root, 9, 0, 2, 0),
        hash_header(root, 0, 0, 2, MAX_HASH_PROOF_LAYERS + 1),
        hash_header(root, 0, 0, 2, 9),
        hash_header([0x77; 32], 0, 0, 2, 0),
    ];
    for header in bad {
        assert!(hash_reply(&fixture.shared, &header).is_none(), "{header:?}");
    }
    // Serving a malformed request writes a reject, not a panic.
    let mut out = Vec::new();
    serve_hash_request(&mut out, &fixture.shared, &bad[0]).unwrap();
    assert!(matches!(
        wire::read_message(&mut std::io::Cursor::new(out)).unwrap(),
        Some(wire::Message::HashReject(_))
    ));
    fixture.cleanup();
}

#[test]
fn serving_a_deep_proof_that_used_to_exceed_the_cap() {
    let mut fixture = ServingFixture::new("work", metadata::V2_BLOCK_SIZE as u64, 1, true, &[]);
    // Pretend the file has a tall Merkle tree while keeping only two real
    // hashes. The padded layer's root is real, so the reply can still be
    // checked end to end. The fixture holds the only reference, so the mapping
    // can be adjusted in place.
    let width = 1usize << 17;
    let mut padded = vec![[0u8; 32]; width];
    padded[0] = [1; 32];
    padded[1] = [2; 32];
    let root = metadata::merkle_root_v2(&padded);
    {
        let shared = Arc::get_mut(&mut fixture.shared).expect("sole reference");
        let entry = shared.v2_pieces[0].as_mut().unwrap();
        entry.root = root;
        entry.leaves = 1;
        entry.layer_nodes = width;
        entry.layer_size = 2;
        shared.v2_layers.insert(root, vec![[1; 32], [2; 32]]);
    }
    fixture.root = root;

    // proof_layers = 16 is within the tree height (17) and folds
    // 2 * 2^16 hashes, twice the old cap.
    let header = hash_header(root, 0, 0, 2, 16);
    let hashes = hash_reply(&fixture.shared, &header).expect("deep proof is served");
    assert_eq!(hashes.len(), 2 + 16);
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}

#[test]
fn serving_rejects_a_request_whose_work_exceeds_the_cap() {
    let mut fixture =
        ServingFixture::new("work-abuse", metadata::V2_BLOCK_SIZE as u64, 1, true, &[]);
    let root = fixture.root;
    // A very tall tree with a known piece layer: without the work cap these
    // requests would be answered, so a reject must come from the cap.
    {
        let shared = Arc::get_mut(&mut fixture.shared).expect("sole reference");
        let entry = shared.v2_pieces[0].as_mut().unwrap();
        entry.leaves = 1;
        entry.layer_nodes = 1 << 22;
        entry.layer_size = 2;
        shared.v2_layers.insert(root, vec![[1; 32], [2; 32]]);
    }

    // proof_layers = 21 is within the tree height (22) but folds
    // 2 * 2^21 hashes, twice the cap.
    assert!(hash_reply(&fixture.shared, &hash_header(root, 0, 0, 2, 21)).is_none());
    // A wide range with many uncles is abusive too:
    // 512 * 2^13 hashes exceeds the cap.
    assert!(hash_reply(&fixture.shared, &hash_header(root, 0, 0, 512, 21)).is_none());
    fixture.cleanup();
}

#[test]
fn serving_many_requests_concurrently_stays_bounded() {
    let fixture = ServingFixture::new(
        "concurrent",
        4 * metadata::V2_BLOCK_SIZE as u64,
        64,
        true,
        &[true, true],
    );
    let root = fixture.root;
    let shared = Arc::clone(&fixture.shared);
    let handles: Vec<_> = (0..8)
        .map(|worker| {
            let shared = Arc::clone(&shared);
            thread::spawn(move || {
                let mut replies = 0usize;
                for round in 0..100u32 {
                    // Alternate a piece-layer pair with a wide leaf range; both
                    // are fully backed by layers and pieces 0-1 on disk.
                    let header = if (round + worker) % 2 == 0 {
                        hash_header(root, 2, (round % 32) * 2, 2, 5)
                    } else {
                        hash_header(root, 0, 0, 8, 7)
                    };
                    let hashes = hash_reply(&shared, &header).expect("bounded request is served");
                    assert!(
                        hashes.len()
                            <= MAX_HASH_REQUEST_LENGTH as usize + MAX_HASH_PROOF_LAYERS as usize
                    );
                    replies += 1;
                }
                replies
            })
        })
        .collect();
    let total: usize = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .sum();
    assert!(total > 0);
    drop(shared);
    fixture.cleanup();
}

/// A writer that accepts a fixed byte budget and then stops reading, like a
/// peer whose socket buffer is full.
struct BudgetWriter {
    remaining: usize,
}

impl Write for BudgetWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "peer not reading",
            ));
        }
        let take = buffer.len().min(self.remaining);
        self.remaining -= take;
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn serving_to_a_peer_that_stops_reading_is_bounded() {
    let fixture = ServingFixture::new(
        "backpressure",
        metadata::V2_BLOCK_SIZE as u64,
        512,
        true,
        &[],
    );
    let root = fixture.root;
    let mut writer = BudgetWriter {
        remaining: 64 * 1024,
    };
    let header = hash_header(root, 0, 0, MAX_HASH_REQUEST_LENGTH, 8);
    let mut served = 0usize;
    // The reply is larger than the budget: the write fails cleanly instead of
    // queueing replies without bound.
    let result = loop {
        match serve_hash_request(&mut writer, &fixture.shared, &header) {
            Ok(()) => served += 1,
            Err(error) => break error,
        }
        assert!(
            served < 100,
            "the writer must eventually apply backpressure"
        );
    };
    assert_eq!(result.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(writer.remaining, 0);
    assert!(served < 100);
    fixture.cleanup();
}

#[test]
fn serving_leaf_layer_falls_back_to_disk_when_the_piece_layer_is_unknown() {
    // With 16 KiB pieces the piece layer is the leaf layer. A resumed piece
    // may have no recorded hash yet, so the data on disk answers instead.
    let mut fixture = ServingFixture::new(
        "leaf-eq",
        metadata::V2_BLOCK_SIZE as u64,
        2,
        false,
        &[true, true],
    );
    {
        let shared = Arc::get_mut(&mut fixture.shared).expect("sole reference");
        let recorded = shared.v2_leaves.as_ref().unwrap();
        for slot in recorded.lock().unwrap().iter_mut() {
            *slot = None;
        }
    }
    let header = hash_header(fixture.root, 0, 0, 2, 0);
    let hashes = hash_reply(&fixture.shared, &header).expect("disk leaves are served");
    assert_valid_served(&fixture, header, &hashes);
    fixture.cleanup();
}
