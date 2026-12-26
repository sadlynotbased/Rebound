use super::*;

#[test]
fn reject_accounting_is_saturating_and_ignores_unsolicited_blocks() {
    // Defensive: even if an unsolicited block was counted, a reject must not
    // underflow `requested - received_count`.
    let mut job = PieceJob::new(0, 4 * wire::BLOCK_SIZE as usize);
    job.requested = 1;
    job.received_count = 2;
    assert_eq!(job.rejected_in_flight(), 0);

    let mut job = PieceJob::new(0, 4 * wire::BLOCK_SIZE as usize);
    job.requested = 2;
    job.received[0] = true;
    job.received_count = 1;
    assert!(job.accepts_block(1));
    assert!(!job.accepts_block(0), "already received");
    assert!(!job.accepts_block(2), "never requested");
    assert!(!job.accepts_block(4), "past the end");
}

/// Shared state whose storage is shorter than its piece, so a write fails.
fn shared_with_short_storage() -> (Arc<Shared>, PathBuf, Vec<u8>) {
    let data = b"12345678".to_vec();
    let piece_length = 8u64;
    let info = TorrentInfo {
        name: "short.bin".to_string(),
        piece_length,
        pieces: vec![sha1::sha1(&data)],
        files: vec![metadata::FileEntry {
            path: PathBuf::from("short.bin"),
            length: 4,
            padding: false,
        }],
        is_multi: false,
        total_length: 4,
        private: false,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let directory =
        std::env::temp_dir().join(format!("rebound-short-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let storage = Storage::create(&directory.join("short.bin"), &info).unwrap();

    // Five pieces keep the download out of endgame; otherwise claiming the
    // piece immediately puts it back in the queue and hides the bug.
    let num_pieces = 5;
    let wanted = all_pieces(num_pieces);
    let mut hashes = vec![[0u8; 20]; num_pieces];
    hashes[0] = sha1::sha1(&data);
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [1; 20],
        private: false,
        info_hash_v2: None,
        v2_only: false,
        v2_pieces: Vec::new(),
        v2_layers: BTreeMap::new(),
        v2_leaves: None,
        pieces: hashes,
        has_piece_hashes: true,
        merkle_root: None,
        merkle_leaves: None,
        piece_length,
        total_length: piece_length * num_pieces as u64,
        num_pieces,
        wanted,
        have: Mutex::new(Bitfield::new(num_pieces)),
        servable: all_pieces(num_pieces),
        availability: Mutex::new(vec![0; num_pieces]),
        queue: Mutex::new(VecDeque::from(vec![0u32])),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(num_pieces),
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });
    (shared, directory, data)
}

#[test]
fn a_storage_write_failure_puts_the_piece_back_in_the_queue() {
    let (shared, directory, data) = shared_with_short_storage();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_shared = Arc::clone(&shared);
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        handshake::read(&mut socket, &[1; 20]).unwrap();
        handshake::write(&mut socket, &[1; 20], &[2; 20], true, false).unwrap();
        let mut stream = PeerStream::Plain(socket);
        let mut peer_has = None;
        let pool = PeerPool::new(&[], Duration::from_millis(10));
        let choke = ChokeManager::new();
        choke.register(1);
        run_peer(
            &mut stream,
            &server_shared,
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
    });

    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();
    handshake::write(&mut socket, &[1; 20], &[3; 20], true, false).unwrap();
    handshake::read(&mut socket, &[1; 20]).unwrap();
    let mut bitfield = Bitfield::new(5);
    bitfield.set(0);
    wire::write_message(
        &mut socket,
        &wire::Message::Bitfield(bitfield.as_bytes().to_vec()),
    )
    .unwrap();
    wire::write_message(&mut socket, &wire::Message::Unchoke).unwrap();
    loop {
        match wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() {
            Some(wire::Message::Request {
                index,
                begin,
                length,
            }) => {
                assert_eq!((index, begin, length), (0, 0, 8));
                wire::write_message(
                    &mut socket,
                    &wire::Message::Piece {
                        index,
                        begin,
                        data: data.clone(),
                    },
                )
                .unwrap();
                break;
            }
            Some(_) => {}
            None => panic!("session ended before requesting the piece"),
        }
    }

    let result = server.join().unwrap();
    assert!(result.is_err(), "the storage write failed");
    assert!(!shared.have.lock().unwrap().get(0));
    assert!(
        shared.queue.lock().unwrap().contains(&0),
        "the piece must not be lost from the queue"
    );
    std::fs::remove_dir_all(directory).unwrap();
}
