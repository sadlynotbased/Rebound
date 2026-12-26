use super::*;
use std::net::TcpStream;

/// A Shared state for an eight-piece download with nothing on disk yet.
///
/// `queue`/`claimed` start empty; tests seed what they need.
fn shared_for_download() -> (Arc<Shared>, PathBuf) {
    use crate::metadata::FileEntry;
    let num_pieces = 8;
    let piece_length = wire::BLOCK_SIZE as u64;
    let info = TorrentInfo {
        name: "stall.bin".to_string(),
        piece_length,
        pieces: vec![[0u8; 20]; num_pieces],
        files: vec![FileEntry {
            path: PathBuf::from("stall.bin"),
            length: piece_length * num_pieces as u64,
            padding: false,
        }],
        is_multi: false,
        total_length: piece_length * num_pieces as u64,
        private: false,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let directory =
        std::env::temp_dir().join(format!("rebound-stall-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let storage = Storage::create(&directory.join("stall.bin"), &info).unwrap();
    let wanted = all_pieces(num_pieces);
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
        piece_length,
        total_length: info.total_length,
        num_pieces,
        wanted,
        have: Mutex::new(Bitfield::new(num_pieces)),
        servable: all_pieces(num_pieces),
        availability: Mutex::new(vec![0; num_pieces]),
        queue: Mutex::new(VecDeque::new()),
        claimed: Mutex::new(BTreeMap::new()),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(num_pieces),
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        super_seed: None,
    });
    (shared, directory)
}

/// A loopback stream pair, the far end reading messages like a peer would.
fn stream_pair() -> (PeerStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = std::net::TcpStream::connect(address).unwrap();
    let (socket, _) = listener.accept().unwrap();
    (PeerStream::Plain(socket), client)
}

/// Job with `blocks` blocks requested and none received, stalled `age` ago.
fn stalled_job(index: u32, blocks: u32, age: Duration) -> PieceJob {
    let piece_length = wire::BLOCK_SIZE as usize * blocks as usize;
    let mut job = PieceJob::new(index, piece_length);
    job.requested = blocks;
    job.progress = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
    job
}

#[test]
fn a_stalled_job_is_cancelled_and_requeued() {
    let (shared, directory) = shared_for_download();
    let (mut stream, mut peer) = stream_pair();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut jobs = vec![stalled_job(3, 2, STALE_JOB + Duration::from_secs(10))];
    let mut in_flight = 2;
    let mut skip = BTreeMap::new();

    drop_stale_jobs(
        &mut stream,
        &shared,
        "127.0.0.1:9".parse().unwrap(),
        &mut jobs,
        &mut in_flight,
        &mut skip,
        STALE_JOB,
    )
    .unwrap();

    // The job is gone, its outstanding blocks no longer count, the piece is
    // back in the queue for other peers and skipped by this one.
    assert!(jobs.is_empty());
    assert_eq!(in_flight, 0);
    assert!(shared.queue.lock().unwrap().contains(&3));
    assert!(skip.contains_key(&3));
    // The peer was told we no longer expect its blocks (BEP 3).
    let mut wire_buf: Vec<u8> = Vec::new();
    for block in 0..2u32 {
        match wire::read_message_buf(&mut peer, &mut wire_buf)
            .unwrap()
            .unwrap()
        {
            wire::Message::Cancel {
                index,
                begin,
                length,
            } => {
                assert_eq!(index, 3);
                assert_eq!(begin, block * wire::BLOCK_SIZE);
                assert_eq!(length, wire::BLOCK_SIZE);
            }
            other => panic!("expected a cancel, got {other:?}"),
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_job_that_still_makes_progress_is_kept() {
    let (shared, directory) = shared_for_download();
    let (mut stream, mut peer) = stream_pair();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    // Half the blocks arrived recently: not stalled.
    let mut job = stalled_job(1, 2, Duration::ZERO);
    job.received[0] = true;
    job.received_count = 1;
    let mut jobs = vec![job];
    let mut in_flight = 2;
    let mut skip = BTreeMap::new();

    drop_stale_jobs(
        &mut stream,
        &shared,
        "127.0.0.1:9".parse().unwrap(),
        &mut jobs,
        &mut in_flight,
        &mut skip,
        STALE_JOB,
    )
    .unwrap();

    assert_eq!(jobs.len(), 1);
    assert_eq!(in_flight, 2);
    assert!(skip.is_empty());
    assert!(shared.queue.lock().unwrap().is_empty());
    // No cancels were written.
    match wire::read_message(&mut peer) {
        Ok(None) => {}
        Ok(Some(other)) => panic!("unexpected message {other:?}"),
        Err(error) if is_timeout(&error) => {}
        Err(error) => panic!("{error}"),
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_job_for_a_piece_completed_elsewhere_is_dropped_without_waiting() {
    // A connection whose peer stopped sending never sees the block that
    // would trigger the `have` check, so its whole request window stays
    // hostage (up to PEER_WINDOW blocks) even though the piece is already
    // ours. drop_stale_jobs frees such a job right away.
    let (shared, directory) = shared_for_download();
    let (mut stream, mut peer) = stream_pair();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    // Complete piece 4 behind the connection's back; the job itself is
    // perfectly fresh, so only the completed-elsewhere check can drop it.
    let data = vec![0u8; wire::BLOCK_SIZE as usize];
    shared.complete_piece(4, &data).unwrap();
    let mut jobs = vec![stalled_job(4, 2, Duration::ZERO)];
    let mut in_flight = 2;
    let mut skip = BTreeMap::new();

    drop_stale_jobs(
        &mut stream,
        &shared,
        "127.0.0.1:9".parse().unwrap(),
        &mut jobs,
        &mut in_flight,
        &mut skip,
        STALE_JOB,
    )
    .unwrap();

    assert!(jobs.is_empty());
    assert_eq!(in_flight, 0);
    // The kept piece is not requeued and not skipped.
    assert!(shared.queue.lock().unwrap().is_empty());
    assert!(skip.is_empty());
    // The outstanding requests were cancelled (BEP 3).
    let mut wire_buf: Vec<u8> = Vec::new();
    for block in 0..2u32 {
        match wire::read_message_buf(&mut peer, &mut wire_buf)
            .unwrap()
            .unwrap()
        {
            wire::Message::Cancel { index, begin, .. } => {
                assert_eq!(index, 4);
                assert_eq!(begin, block * wire::BLOCK_SIZE);
            }
            other => panic!("expected a cancel, got {other:?}"),
        }
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn a_reclaimed_piece_leaves_the_claim_tracker_stale() {
    // The requeued piece is not completed, so its claim entry keeps its old
    // timestamp and idle peers may duplicate it (endgame recovery).
    let (shared, directory) = shared_for_download();
    let (mut stream, _peer) = stream_pair();
    let at = Instant::now()
        .checked_sub(STALE_PIECE + Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    shared.claimed.lock().unwrap().insert(
        0,
        ClaimTrack {
            last_block: at,
            window: at,
            blocks: 0,
        },
    );
    let mut jobs = vec![stalled_job(0, 1, STALE_JOB + Duration::from_secs(1))];
    let mut in_flight = 1;
    let mut skip = BTreeMap::new();

    drop_stale_jobs(
        &mut stream,
        &shared,
        "127.0.0.1:9".parse().unwrap(),
        &mut jobs,
        &mut in_flight,
        &mut skip,
        STALE_JOB,
    )
    .unwrap();

    let (piece, track) = shared.stale_claims().remove(0);
    assert_eq!(piece, 0);
    assert!(track.last_block.elapsed() > STALE_PIECE);
    std::fs::remove_dir_all(directory).unwrap();
}

/// A five-piece downloading torrent whose first piece hashes to `data`.
///
/// Five pieces keep the download out of endgame, so claiming is exclusive.
fn shared_with_first_piece(data: &[u8]) -> (Arc<Shared>, PathBuf) {
    use crate::metadata::FileEntry;
    let num_pieces = 5;
    let piece_length = wire::BLOCK_SIZE as u64 * 3;
    let mut pieces = vec![[0u8; 20]; num_pieces];
    pieces[0] = sha1::sha1(data);
    let info = TorrentInfo {
        name: "dup.bin".to_string(),
        piece_length,
        pieces,
        files: vec![FileEntry {
            path: PathBuf::from("dup.bin"),
            length: piece_length * num_pieces as u64,
            padding: false,
        }],
        is_multi: false,
        total_length: piece_length * num_pieces as u64,
        private: false,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let directory =
        std::env::temp_dir().join(format!("rebound-dup-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let storage = Storage::create(&directory.join("dup.bin"), &info).unwrap();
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
        piece_length,
        total_length: info.total_length,
        num_pieces,
        wanted: all_pieces(num_pieces),
        have: Mutex::new(Bitfield::new(num_pieces)),
        servable: all_pieces(num_pieces),
        availability: Mutex::new(vec![0; num_pieces]),
        queue: Mutex::new(VecDeque::from(vec![0u32])),
        claimed: Mutex::new(BTreeMap::new()),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(num_pieces),
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        super_seed: None,
    });
    (shared, directory)
}

#[test]
fn a_duplicate_job_for_a_completed_piece_is_cancelled() {
    // Endgame duplicates download pieces another peer may finish first: once
    // the piece is ours, the rest of the duplicate must be cancelled instead
    // of pulling a copy that is never kept.
    let data = vec![0x11u8; wire::BLOCK_SIZE as usize * 3];
    let (shared, directory) = shared_with_first_piece(&data);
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
        let _ = run_peer(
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
        );
    });

    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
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

    // The session claims piece 0 and requests all three of its blocks.
    let mut requested = Vec::new();
    let mut wire_buf: Vec<u8> = Vec::new();
    while requested.len() < 3 {
        if let wire::Message::Request { begin, .. } =
            wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap()
        {
            requested.push(begin);
        }
    }
    assert_eq!(requested, vec![0, 16384, 32768]);

    // Another peer completes the piece while the job is in flight.
    shared.complete_piece(0, &data).unwrap();

    // The next block still delivers the duplicate: it must be dropped with
    // the outstanding blocks cancelled (BEP 3), not buffered for a piece we
    // already keep.
    wire::write_message(
        &mut socket,
        &wire::Message::Piece {
            index: 0,
            begin: 0,
            data: data[..wire::BLOCK_SIZE as usize].to_vec(),
        },
    )
    .unwrap();
    let mut cancelled = Vec::new();
    while cancelled.len() < 3 {
        if let wire::Message::Cancel { begin, .. } =
            wire::read_message_buf(&mut socket, &mut wire_buf)
                .unwrap()
                .unwrap()
        {
            cancelled.push(begin);
        }
    }
    assert_eq!(cancelled, vec![0, 16384, 32768]);
    assert!(
        shared.queue.lock().unwrap().is_empty(),
        "the kept piece must not be requeued"
    );
    drop(socket);
    server.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}
