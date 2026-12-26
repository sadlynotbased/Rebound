use super::*;

/// One torrent shared by a peer session, with every piece already on disk.
struct Fixture {
    shared: Arc<Shared>,
    directory: PathBuf,
    data: Vec<Vec<u8>>,
    hashes: Vec<[u8; 20]>,
    root: Option<[u8; 20]>,
}

/// Build a complete torrent: `merkle` sets a BEP 30 root and `full_hashes`
/// decides whether the per-piece SHA-1 list is known.
fn fixture(
    label: &str,
    piece_length: u64,
    pieces: usize,
    merkle: bool,
    full_hashes: bool,
) -> Fixture {
    let data: Vec<Vec<u8>> = (0..pieces)
        .map(|index| vec![0x40 + index as u8; piece_length as usize])
        .collect();
    let hashes: Vec<[u8; 20]> = data.iter().map(|piece| sha1::sha1(piece)).collect();
    let root = merkle.then(|| metadata::merkle_root(&hashes));
    let total_length = piece_length * pieces as u64;
    let info = TorrentInfo {
        name: "send.bin".to_string(),
        piece_length,
        pieces: hashes.clone(),
        files: vec![FileEntry {
            path: PathBuf::from("send.bin"),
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
        "rebound-send-hashpiece-{}-{label}-{unique}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&directory);
    let mut storage = Storage::create(&directory.join("send.bin"), &info).unwrap();
    for (index, piece) in data.iter().enumerate() {
        storage
            .write_at(index as u64 * piece_length, piece)
            .unwrap();
    }

    let mut have = Bitfield::new(pieces);
    let mut wanted = Bitfield::new(pieces);
    for index in 0..pieces {
        have.set(index);
        wanted.set(index);
    }
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [1; 20],
        private: false,
        info_hash_v2: None,
        v2_only: false,
        v2_pieces: Vec::new(),
        v2_layers: BTreeMap::new(),
        v2_leaves: None,
        pieces: if full_hashes {
            hashes.clone()
        } else {
            vec![root.unwrap()]
        },
        has_piece_hashes: full_hashes,
        merkle_root: root,
        // A root-only Merkle torrent fills this map as pieces complete.
        merkle_leaves: (merkle && !full_hashes).then(|| Mutex::new(vec![None; pieces])),
        piece_length,
        total_length,
        num_pieces: pieces,
        wanted,
        have: Mutex::new(have),
        servable: all_pieces(pieces),
        availability: Mutex::new(vec![0; pieces]),
        queue: Mutex::new(VecDeque::new()),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(total_length),
        initial_downloaded: total_length,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, total_length)),
        remaining: AtomicUsize::new(0),
        // Keep the session alive after it has everything; it is only kept
        // from returning early by this flag.
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });
    Fixture {
        shared,
        directory,
        data,
        hashes,
        root,
    }
}

/// Accept one connection and run a peer session over it.
fn spawn_session(
    listener: TcpListener,
    shared: &Arc<Shared>,
    address: SocketAddr,
) -> thread::JoinHandle<()> {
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
        let _ = run_peer(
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
        );
    })
}

/// What a peer got back for one request.
#[derive(Debug)]
enum Answer {
    Hash(extension::HashPiece),
    Plain {
        index: u32,
        begin: u32,
        data: Vec<u8>,
    },
}

/// Connect a peer that advertises `Tr_hashpiece`, then send `requests` and
/// collect one answer per request.
fn request(fixture: &Fixture, requests: &[(u32, u32, u32)]) -> Vec<Answer> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = spawn_session(listener, &fixture.shared, address);
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();

    // The peer uses extended id 7 for the hashpiece messages it receives.
    let handshake = Value::dict([("m", Value::dict([(extension::TR_HASHPIECE, Value::int(7))]))]);
    wire::write_message(
        &mut socket,
        &wire::Message::Extended {
            id: extension::HANDSHAKE_ID,
            payload: bencode::encode_to_vec(&handshake),
        },
    )
    .unwrap();
    wire::write_message(&mut socket, &wire::Message::Interested).unwrap();
    loop {
        match wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() {
            Some(wire::Message::Unchoke) => break,
            Some(_) => {}
            None => panic!("session closed before unchoking"),
        }
    }

    for &(index, begin, length) in requests {
        wire::write_message(
            &mut socket,
            &wire::Message::Request {
                index,
                begin,
                length,
            },
        )
        .unwrap();
    }

    let mut answers = Vec::new();
    while answers.len() < requests.len() {
        match wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() {
            Some(wire::Message::Extended { id: 7, payload }) => {
                answers.push(Answer::Hash(extension::decode_hashpiece(&payload).unwrap()));
            }
            Some(wire::Message::Piece { index, begin, data }) => {
                answers.push(Answer::Plain { index, begin, data });
            }
            Some(_) => {}
            None => panic!("session closed before answering"),
        }
    }
    drop(socket);
    server.join().unwrap();
    answers
}

#[test]
fn uploads_a_hashpiece_with_a_verifiable_path() {
    let fixture = fixture("path", 32, 4, true, true);
    let answers = request(&fixture, &[(2, 0, 32)]);
    let Answer::Hash(message) = &answers[0] else {
        panic!("expected a hashpiece, got {:?}", answers[0]);
    };
    assert_eq!((message.index, message.begin), (2, 0));
    assert_eq!(message.data, fixture.data[2]);
    let path: Vec<(usize, [u8; 20])> = message
        .hashes
        .iter()
        .map(|node| (node.offset, node.hash))
        .collect();
    let width = fixture.hashes.len().next_power_of_two();
    assert!(metadata::verify_merkle_path(
        sha1::sha1(&message.data),
        2,
        width,
        &path,
        fixture.root.unwrap()
    ));
    std::fs::remove_dir_all(fixture.directory).unwrap();
}

#[test]
fn later_subpieces_carry_an_empty_hash_list() {
    let fixture = fixture("offset", 32 * 1024, 2, true, true);
    let answers = request(&fixture, &[(1, 16 * 1024, 16 * 1024)]);
    let Answer::Hash(message) = &answers[0] else {
        panic!("expected a hashpiece, got {:?}", answers[0]);
    };
    assert_eq!((message.index, message.begin), (1, 16 * 1024));
    assert!(message.hashes.is_empty(), "only begin 0 carries a path");
    assert_eq!(message.data, fixture.data[1][16 * 1024..]);
    std::fs::remove_dir_all(fixture.directory).unwrap();
}

#[test]
fn non_merkle_peer_still_gets_a_plain_piece() {
    let fixture = fixture("plain", 32, 2, false, true);
    let answers = request(&fixture, &[(1, 0, 32)]);
    let Answer::Plain { index, begin, data } = &answers[0] else {
        panic!("expected a plain piece, got {:?}", answers[0]);
    };
    assert_eq!((*index, *begin), (1, 0));
    assert_eq!(data, &fixture.data[1]);
    std::fs::remove_dir_all(fixture.directory).unwrap();
}

#[test]
fn missing_piece_hashes_fall_back_to_a_plain_piece() {
    // A Merkle torrent known only by its root: no path can be built.
    let fixture = fixture("magnet", 32, 2, true, false);
    let answers = request(&fixture, &[(0, 0, 32)]);
    let Answer::Plain { index, begin, data } = &answers[0] else {
        panic!("expected a plain piece, got {:?}", answers[0]);
    };
    assert_eq!((*index, *begin), (0, 0));
    assert_eq!(data, &fixture.data[0]);
    std::fs::remove_dir_all(fixture.directory).unwrap();
}

#[test]
fn root_only_hashes_accumulate_into_a_valid_hashpiece() {
    let fixture = fixture("accumulate", 32, 4, true, false);
    {
        // Start empty so every hash below comes from completing a piece.
        let mut have = fixture.shared.have.lock().unwrap();
        for index in 0..4 {
            have.clear(index);
        }
    }
    // Only piece 2 is complete: its sibling and uncle are still unknown.
    fixture.shared.complete_piece(2, &fixture.data[2]).unwrap();
    // The fixture starts with nothing remaining, so completion would mark the
    // session finished and end it before it can serve the request.
    fixture.shared.finished.store(false, Ordering::Relaxed);
    let answers = request(&fixture, &[(2, 0, 32)]);
    assert!(
        matches!(answers[0], Answer::Plain { .. }),
        "expected a plain piece while uncles are missing, got {:?}",
        answers[0]
    );

    for index in [0u32, 1, 3] {
        fixture
            .shared
            .complete_piece(index, &fixture.data[index as usize])
            .unwrap();
    }
    fixture.shared.finished.store(false, Ordering::Relaxed);
    // Every leaf is known now, so the same request is provable.
    let answers = request(&fixture, &[(2, 0, 32)]);
    let Answer::Hash(message) = &answers[0] else {
        panic!("expected a hashpiece, got {:?}", answers[0]);
    };
    assert_eq!((message.index, message.begin), (2, 0));
    assert_eq!(message.data, fixture.data[2]);
    let path: Vec<(usize, [u8; 20])> = message
        .hashes
        .iter()
        .map(|node| (node.offset, node.hash))
        .collect();
    let width = fixture.hashes.len().next_power_of_two();
    assert!(metadata::verify_merkle_path(
        sha1::sha1(&message.data),
        2,
        width,
        &path,
        fixture.root.unwrap()
    ));
    std::fs::remove_dir_all(fixture.directory).unwrap();
}
