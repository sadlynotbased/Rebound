use super::*;

#[test]
fn uploads_pieces_to_interested_peers() {
    use crate::metadata::FileEntry;

    // A single-piece torrent that is already complete on disk.
    let info = TorrentInfo {
        name: "up.bin".to_string(),
        piece_length: 8,
        pieces: vec![sha1::sha1(b"upload!!")],
        files: vec![FileEntry {
            path: PathBuf::from("up.bin"),
            length: 8,
            padding: false,
        }],
        is_multi: false,
        total_length: 8,
        private: false,
    };
    let directory = std::env::temp_dir().join(format!("rebound-upload-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&directory);
    let path = directory.join("up.bin");
    let mut storage = Storage::create(&path, &info).unwrap();
    storage.write_at(0, b"upload!!").unwrap();

    let mut have = Bitfield::new(1);
    have.set(0);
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
        has_piece_hashes: true,
        merkle_root: None,
        merkle_leaves: None,
        piece_length: 8,
        total_length: 8,
        num_pieces: 1,
        wanted: {
            let mut wanted = Bitfield::new(1);
            wanted.set(0);
            wanted
        },
        have: Mutex::new(have),
        servable: all_pieces(1),
        availability: Mutex::new(vec![0]),
        queue: Mutex::new(VecDeque::new()),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(8),
        initial_downloaded: 8,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 8)),
        remaining: AtomicUsize::new(0),
        finished: AtomicBool::new(true),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });
    let pool = Arc::new(PeerPool::new(&[], Duration::from_millis(10)));
    let choke = Arc::new(ChokeManager::new());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let shared_server = Arc::clone(&shared);
    let pool_server = Arc::clone(&pool);
    let choke_server = Arc::clone(&choke);
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        handshake::read(&mut socket, &[1; 20]).unwrap();
        handshake::write(&mut socket, &[1; 20], &[2; 20], true, false).unwrap();
        let mut stream = PeerStream::Plain(socket);
        let mut peer_has = None;
        choke_server.register(1);
        let _ = run_peer(
            &mut stream,
            &shared_server,
            &pool_server,
            &choke_server,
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
    wire::write_message(&mut socket, &wire::Message::Interested).unwrap();
    wire::write_message(
        &mut socket,
        &wire::Message::Request {
            index: 0,
            begin: 0,
            length: 8,
        },
    )
    .unwrap();

    let mut received = None;
    while received.is_none() {
        match wire::read_message_buf(&mut socket, &mut wire_buf)
            .unwrap()
            .unwrap()
        {
            wire::Message::Piece { index, begin, data } => {
                assert_eq!((index, begin), (0, 0));
                received = Some(data);
            }
            wire::Message::Unchoke
            | wire::Message::Choke
            | wire::Message::Bitfield(_)
            | wire::Message::HaveAll
            | wire::Message::HaveNone
            | wire::Message::Extended { .. }
            | wire::Message::Have(_)
            | wire::Message::KeepAlive => {}
            other => panic!("unexpected message {other:?}"),
        }
    }
    assert_eq!(received.unwrap(), b"upload!!");
    drop(socket);
    server.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}
