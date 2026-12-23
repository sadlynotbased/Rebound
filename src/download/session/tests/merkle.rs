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
        super_seed: None,
    });
    (shared, directory, data)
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

    let mut bitfield = Bitfield::new(2);
    bitfield.set(0);
    bitfield.set(1);
    wire::write_message(
        &mut socket,
        &wire::Message::Bitfield(bitfield.as_bytes().to_vec()),
    )
    .unwrap();
    wire::write_message(&mut socket, &wire::Message::Unchoke).unwrap();

    let mut corrupted = None;
    loop {
        match wire::read_message(&mut socket) {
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
