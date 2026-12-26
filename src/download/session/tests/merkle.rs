use super::*;

/// A two-piece Merkle torrent shared by a peer session, with only the root
/// hash known (no per-piece hashes). Returns the shared state, its temp
/// directory and the two piece payloads.
fn merkle_shared() -> (Arc<Shared>, PathBuf, Vec<Vec<u8>>) {
    let piece_length = 8u64;
    let data = vec![b"piece-00".to_vec(), b"piece-11".to_vec()];
    let leaves: Vec<[u8; 20]> = data.iter().map(|piece| sha1::sha1(piece)).collect();
    let root = metadata::merkle_root(&leaves);
    let info = TorrentInfo {
        name: "merkle.bin".to_string(),
        piece_length,
        pieces: vec![root],
        files: vec![FileEntry {
            path: PathBuf::from("merkle.bin"),
            length: 16,
            padding: false,
        }],
        is_multi: false,
        total_length: 16,
        private: false,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let directory =
        std::env::temp_dir().join(format!("rebound-hashpiece-{}-{unique}", std::process::id()));
    let _ = std::fs::create_dir_all(&directory);
    let storage = Storage::create(&directory.join("merkle.bin"), &info).unwrap();

    let mut wanted = Bitfield::new(2);
    wanted.set(0);
    wanted.set(1);
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [1; 20],
        private: false,
        info_hash_v2: None,
        v2_only: false,
        v2_pieces: Vec::new(),
        v2_layers: BTreeMap::new(),
        v2_leaves: None,
        pieces: info.pieces.clone(),
        has_piece_hashes: false,
        merkle_root: Some(root),
        merkle_leaves: Some(Mutex::new(vec![None; 2])),
        piece_length,
        total_length: 16,
        num_pieces: 2,
        wanted,
        have: Mutex::new(Bitfield::new(2)),
        servable: all_pieces(2),
        availability: Mutex::new(vec![0; 2]),
        queue: Mutex::new(VecDeque::from(vec![0u32, 1])),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(2),
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });
    (shared, directory, data)
}

#[test]
fn the_last_piece_records_its_leaf_before_finishing() {
    let (shared, directory, data) = merkle_shared();
    let leaves = shared.merkle_leaves.as_ref().unwrap();
    // Hold the leaf lock so `complete_piece` has to wait for it.
    let guard = leaves.lock().unwrap();
    let worker_shared = Arc::clone(&shared);
    let payload = data[0].clone();
    let worker = thread::spawn(move || worker_shared.complete_piece(0, &payload).unwrap());

    // The piece must not be counted as done while its leaf is unrecorded:
    // `complete_piece` keeps the `have` lock until the leaf is written.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if shared.have.try_lock().is_err() {
            // Blocked on the leaf lock while still holding `have`: correct.
            break;
        }
        assert_eq!(
            shared.remaining.load(Ordering::Relaxed),
            2,
            "remaining dropped before the Merkle leaf was recorded"
        );
        assert!(Instant::now() < deadline, "complete_piece never blocked");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(shared.remaining.load(Ordering::Relaxed), 2);
    drop(guard);
    worker.join().unwrap();
    assert_eq!(shared.remaining.load(Ordering::Relaxed), 1);
    assert!(shared.merkle_leaves.as_ref().unwrap().lock().unwrap()[0].is_some());
    std::fs::remove_dir_all(directory).unwrap();
}

/// BEP 30 hash list for `piece`: own hash, sibling and uncles to the root.
fn merkle_path(leaves: &[[u8; 20]], piece: usize) -> Vec<extension::HashNode> {
    let width = leaves.len().next_power_of_two();
    let mut level = leaves.to_vec();
    level.resize(width, [0u8; 20]);
    let mut position = piece;
    let mut path = vec![extension::HashNode {
        offset: width - 1 + piece,
        hash: level[piece],
    }];
    while level.len() > 1 {
        let base = level.len() - 1;
        path.push(extension::HashNode {
            offset: base + (position ^ 1),
            hash: level[position ^ 1],
        });
        let mut parents = Vec::new();
        for pair in level.as_chunks::<2>().0 {
            let mut joined = [0u8; 40];
            joined[..20].copy_from_slice(&pair[0]);
            joined[20..].copy_from_slice(&pair[1]);
            parents.push(sha1::sha1(&joined));
        }
        level = parents;
        position /= 2;
    }
    path.push(extension::HashNode {
        offset: 0,
        hash: level[0],
    });
    path
}

/// Accept one session on `listener` and run `run_peer` over it.
fn spawn_merkle_session(
    listener: TcpListener,
    shared: &Arc<Shared>,
    address: SocketAddr,
) -> thread::JoinHandle<io::Result<()>> {
    let shared = Arc::clone(shared);
    thread::spawn(move || {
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
            false,
            true,
            true,
            None,
        )
    })
}

/// Answer every request with a `hashpiece`, corrupting the sibling hash of
/// the first one when `corrupt` is set, then half-close the socket.
///
/// Returns the shared state, its temp directory, the corrupted piece (if
/// any) and the session's result.
fn run_hashpiece_peer(corrupt: bool) -> (Arc<Shared>, PathBuf, Option<u32>, io::Result<()>) {
    let (shared, directory, data) = merkle_shared();
    let leaves: Vec<[u8; 20]> = data.iter().map(|piece| sha1::sha1(piece)).collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_merkle_session(listener, &shared, address);
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();

    let mut bitfield = Bitfield::new(2);
    bitfield.set(0);
    bitfield.set(1);
    wire::write_message(
        &mut socket,
        &wire::Message::Bitfield(bitfield.as_bytes().to_vec()),
    )
    .unwrap();
    // The peer uses extended id 7 for the hashpiece messages it receives.
    let ext_handshake =
        Value::dict([("m", Value::dict([(extension::TR_HASHPIECE, Value::int(7))]))]);
    wire::write_message(
        &mut socket,
        &wire::Message::Extended {
            id: extension::HANDSHAKE_ID,
            payload: bencode::encode_to_vec(&ext_handshake),
        },
    )
    .unwrap();
    wire::write_message(&mut socket, &wire::Message::Unchoke).unwrap();

    let mut corrupted = None;
    loop {
        match wire::read_message_buf(&mut socket, &mut wire_buf) {
            Ok(Some(wire::Message::Request { index, begin, .. })) => {
                let mut hashes = merkle_path(&leaves, index as usize);
                if corrupt && corrupted.is_none() {
                    hashes[1].hash = [0xee; 20];
                    corrupted = Some(index);
                }
                let message = extension::HashPiece {
                    index,
                    begin,
                    hashes,
                    data: data[index as usize].clone(),
                };
                wire::write_message(
                    &mut socket,
                    &wire::Message::Extended {
                        id: extension::OUR_HASHPIECE_ID,
                        payload: extension::encode_hashpiece(&message),
                    },
                )
                .unwrap();
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    let _ = socket.shutdown(std::net::Shutdown::Write);
    let result = server.join().unwrap();
    (shared, directory, corrupted, result)
}

#[test]
fn hashpiece_is_written_only_after_its_merkle_path_checks() {
    let (shared, directory, corrupted, result) = run_hashpiece_peer(false);
    assert!(corrupted.is_none());
    assert!(result.is_ok());
    let have = shared.have.lock().unwrap();
    assert!(have.get(0));
    assert!(have.get(1));
    drop(have);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn hashpiece_with_a_bad_merkle_path_is_requeued() {
    let (shared, directory, corrupted, result) = run_hashpiece_peer(true);
    let index = corrupted.expect("one request was corrupted");
    assert!(result.is_err());
    let have = shared.have.lock().unwrap();
    assert!(!have.get(index as usize));
    drop(have);
    assert!(shared.queue.lock().unwrap().contains(&index));
    std::fs::remove_dir_all(directory).unwrap();
}

/// Shared state, temp directory, piece payloads and hashes of a test torrent.
type ServingFixture = (Arc<Shared>, PathBuf, Vec<Vec<u8>>, Vec<[u8; 32]>);

/// A v2 torrent with `piece_count` 16 KiB pieces of one file, plus its piece
/// layer in [`Shared`] when `with_layers` is set.
fn serving_shared(label: &str, piece_count: usize, with_layers: bool) -> ServingFixture {
    let piece_length = metadata::V2_BLOCK_SIZE as u64;
    let data: Vec<Vec<u8>> = (0..piece_count)
        .map(|index| vec![0x10 + index as u8; metadata::V2_BLOCK_SIZE])
        .collect();
    let hashes: Vec<[u8; 32]> = data.iter().map(|piece| metadata::sha256(piece)).collect();
    let root = metadata::merkle_root_v2(&hashes);
    let total_length = piece_length * piece_count as u64;
    let info = TorrentInfo {
        name: "serving.bin".to_string(),
        piece_length,
        pieces: Vec::new(),
        files: vec![FileEntry {
            path: PathBuf::from("serving.bin"),
            length: total_length,
            padding: false,
        }],
        is_multi: false,
        total_length,
        private: false,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let directory = std::env::temp_dir().join(format!(
        "rebound-serve-hashes-{}-{label}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&directory);
    let storage = Storage::create(&directory.join("serving.bin"), &info).unwrap();
    let width = piece_count.next_power_of_two();
    let v2_pieces = (0..piece_count)
        .map(|index| {
            Some(V2Piece {
                root,
                file_piece: index,
                file_offset: index as u64 * piece_length,
                file_length: total_length,
                leaves: 1,
                layer_nodes: width,
                layer_size: piece_count,
            })
        })
        .collect();
    let mut layers = BTreeMap::new();
    if with_layers {
        layers.insert(root, hashes.clone());
    }
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [1; 20],
        private: false,
        info_hash_v2: Some([0x99; 32]),
        v2_only: true,
        v2_pieces,
        v2_layers: layers,
        v2_leaves: Some(Mutex::new(vec![None; piece_count])),
        pieces: Vec::new(),
        has_piece_hashes: false,
        merkle_root: None,
        merkle_leaves: None,
        piece_length,
        total_length,
        num_pieces: piece_count,
        wanted: Bitfield::new(piece_count),
        have: Mutex::new(Bitfield::new(piece_count)),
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
    (shared, directory, data, hashes)
}

/// Send one hash request to a serving session and return its answer.
fn query_hashes(shared: &Arc<Shared>, header: wire::HashRequestHeader) -> wire::Message {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_merkle_session(listener, shared, address);
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();
    wire::write_message(&mut socket, &wire::Message::HashRequest(header)).unwrap();
    let answer = loop {
        let Some(message) = wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() else {
            panic!("session closed before answering a hash request");
        };
        if matches!(
            message,
            wire::Message::Hashes { .. } | wire::Message::HashReject(_)
        ) {
            break message;
        }
    };
    drop(socket);
    let _ = server.join();
    answer
}

#[test]
fn hash_request_is_answered_with_a_verifiable_proof() {
    let (shared, directory, data, hashes) = serving_shared("valid", 8, true);
    let header = wire::HashRequestHeader {
        pieces_root: metadata::merkle_root_v2(&hashes),
        base_layer: 0,
        index: 2,
        length: 2,
        proof_layers: 2,
    };
    let wire::Message::Hashes {
        header: answered,
        hashes: reply,
    } = query_hashes(&shared, header)
    else {
        panic!("expected a hashes reply");
    };
    assert_eq!(answered, header);
    // Check the reply with the client-side verifier used for downloads.
    let item = HashPending {
        piece: 2,
        data: data[2].clone(),
        entry: *shared.v2_pieces[2].as_ref().unwrap(),
        header,
        offset: 0,
    };
    assert!(verify_hash_reply(&item, &header, &reply));
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn hash_request_serves_a_wider_range() {
    let (shared, directory, _data, hashes) = serving_shared("wide", 8, true);
    let header = wire::HashRequestHeader {
        pieces_root: metadata::merkle_root_v2(&hashes),
        base_layer: 0,
        index: 4,
        length: 4,
        proof_layers: 2,
    };
    let wire::Message::Hashes {
        header: answered,
        hashes: reply,
    } = query_hashes(&shared, header)
    else {
        panic!("expected a hashes reply");
    };
    assert_eq!(answered, header);
    // The first four hashes are the requested range, then the one uncle at
    // the layer above it (the first proof layer is already covered by the
    // requested hashes).
    assert_eq!(reply.len(), 5);
    assert_eq!(&reply[..4], &hashes[4..8]);
    assert_eq!(reply[4], metadata::merkle_root_v2(&hashes[..4]));
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn malformed_hash_requests_are_rejected() {
    let (shared, directory, _data, hashes) = serving_shared("reject", 8, true);
    let good = wire::HashRequestHeader {
        pieces_root: metadata::merkle_root_v2(&hashes),
        base_layer: 0,
        index: 0,
        length: 2,
        proof_layers: 2,
    };
    let cases = [
        // Unknown pieces root.
        wire::HashRequestHeader {
            pieces_root: [0xee; 32],
            ..good
        },
        // Length is not a power of two.
        wire::HashRequestHeader { length: 3, ..good },
        // Length below the BEP 52 minimum.
        wire::HashRequestHeader { length: 1, ..good },
        // Index is not a multiple of length.
        wire::HashRequestHeader { index: 1, ..good },
        // Range runs past the end of the layer.
        wire::HashRequestHeader { index: 8, ..good },
        // Base layer we do not have.
        wire::HashRequestHeader {
            base_layer: 1,
            ..good
        },
        // More proof layers than the tree above the range.
        wire::HashRequestHeader {
            proof_layers: 3,
            ..good
        },
    ];
    for header in cases {
        assert!(
            matches!(query_hashes(&shared, header), wire::Message::HashReject(_)),
            "expected a reject for {header:?}"
        );
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn hash_request_is_rejected_without_a_known_layer() {
    // No piece layers and nothing recorded: nothing can be proven.
    let (shared, directory, _data, hashes) = serving_shared("unknown", 8, false);
    let header = wire::HashRequestHeader {
        pieces_root: metadata::merkle_root_v2(&hashes),
        base_layer: 0,
        index: 0,
        length: 2,
        proof_layers: 2,
    };
    assert!(matches!(
        query_hashes(&shared, header),
        wire::Message::HashReject(_)
    ));
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn verified_reply_hashes_are_recorded_for_later_serving() {
    let (shared, directory, _data, hashes) = serving_shared("learn", 8, true);
    let header = wire::HashRequestHeader {
        pieces_root: metadata::merkle_root_v2(&hashes),
        base_layer: 0,
        index: 2,
        length: 2,
        proof_layers: 2,
    };
    let wire::Message::Hashes { hashes: reply, .. } = query_hashes(&shared, header) else {
        panic!("expected a hashes reply");
    };
    record_hash_reply(&shared, &header, &reply);
    let recorded = shared.v2_leaves.as_ref().unwrap().lock().unwrap();
    assert_eq!(recorded[2], Some(hashes[2]));
    assert_eq!(recorded[3], Some(hashes[3]), "the sibling is proven too");
    assert_eq!(recorded[4], None);
    drop(recorded);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn recorded_piece_hashes_can_be_served() {
    // A magnet download has no piece layers, but hashes recorded as pieces
    // arrive are enough to answer requests covering them.
    let (shared, directory, _data, hashes) = serving_shared("recorded", 8, false);
    {
        let mut recorded = shared.v2_leaves.as_ref().unwrap().lock().unwrap();
        for (slot, hash) in recorded.iter_mut().zip(&hashes) {
            *slot = Some(*hash);
        }
    }
    let header = wire::HashRequestHeader {
        pieces_root: metadata::merkle_root_v2(&hashes),
        base_layer: 0,
        index: 0,
        length: 2,
        proof_layers: 2,
    };
    assert!(matches!(
        query_hashes(&shared, header),
        wire::Message::Hashes { .. }
    ));
    std::fs::remove_dir_all(directory).unwrap();
}
