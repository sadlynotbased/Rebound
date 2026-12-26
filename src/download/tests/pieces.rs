use super::*;

/// Torrent info whose files are `(length, padding)` pairs.
fn torrent_info(piece_length: u64, pieces: usize, files: &[(u64, bool)]) -> TorrentInfo {
    use crate::metadata::FileEntry;
    let files: Vec<FileEntry> = files
        .iter()
        .enumerate()
        .map(|(index, &(length, padding))| FileEntry {
            path: PathBuf::from(format!("file{index}")),
            length,
            padding,
        })
        .collect();
    let total_length = files.iter().map(|file| file.length).sum();
    TorrentInfo {
        name: "test".to_string(),
        piece_length,
        pieces: vec![[0u8; 20]; pieces],
        files,
        is_multi: true,
        total_length,
        private: false,
    }
}

/// A shared download state for `info` with `selection`, storing `data`.
fn shared_with_selection(
    info: &TorrentInfo,
    selection: &metadata::FileSelection,
    data: &[u8],
    have_flags: &[bool],
) -> (Arc<Shared>, PathBuf) {
    let directory = std::env::temp_dir().join(format!(
        "rebound-selection-shared-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let mut storage = Storage::create_with_selection(&directory, info, Some(selection)).unwrap();
    storage.write_at(0, data).unwrap();

    let num_pieces = info.piece_count();
    let mut have = Bitfield::new(num_pieces);
    for (index, flag) in have_flags.iter().enumerate() {
        if *flag {
            have.set(index);
        }
    }
    let wanted = wanted_pieces_for(info, Some(selection));
    let remaining = remaining_wanted(&have, &wanted);
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash: [0x42; 20],
        private: false,
        info_hash_v2: None,
        v2_only: false,
        v2_pieces: Vec::new(),
        v2_layers: BTreeMap::new(),
        v2_leaves: None,
        pieces: info.pieces.clone(),
        has_piece_hashes: info.has_piece_hashes(),
        merkle_root: None,
        merkle_leaves: None,
        piece_length: info.piece_length,
        total_length: info.total_length,
        num_pieces,
        wanted,
        have: Mutex::new(have),
        servable: servable_pieces(info, Some(selection)),
        availability: Mutex::new(vec![0; num_pieces]),
        queue: Mutex::new(VecDeque::new()),
        storage: Mutex::new(storage),
        downloaded: AtomicU64::new(0),
        initial_downloaded: 0,
        started: now,
        speed: Mutex::new(SpeedMeter::new(now, 0)),
        remaining: AtomicUsize::new(remaining),
        finished: AtomicBool::new(false),
        last_report: Mutex::new(now),
        last_progress: Mutex::new(now),
        claimed: Mutex::new(BTreeMap::new()),
        super_seed: None,
    });
    (shared, directory)
}

#[test]
fn boundary_pieces_of_a_selection_are_not_advertised_or_counted() {
    // Two files: the second piece spans the end of a.bin and all of b.bin.
    let info = torrent_info(16, 2, &[(20, false), (12, false)]);
    let selection = metadata::FileSelection::from_indices(&info, &[0]).unwrap();
    let data = vec![0xab; info.total_length as usize];
    let (shared, directory) = shared_with_selection(&info, &selection, &data, &[true, true]);

    // Piece 1 contains unselected bytes, so it is downloaded but not served.
    assert_eq!(shared.servable, bits(&[true, false]));
    assert_eq!(shared.advertised(), bits(&[true, false]));
    assert_eq!(shared.have_bytes(), 16);
    // Both pieces are still wanted (the boundary piece must be verified).
    assert!(shared.wanted.get(1));
    // Nothing is left to download once both are present.
    assert_eq!(shared.left(), 0);

    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn left_counts_only_missing_wanted_pieces() {
    let info = torrent_info(16, 2, &[(20, false), (12, false)]);
    let selection = metadata::FileSelection::from_indices(&info, &[0]).unwrap();
    let data = vec![0u8; info.total_length as usize];
    let (shared, directory) = shared_with_selection(&info, &selection, &data, &[true, false]);
    // Piece 1 is still missing.
    assert_eq!(shared.left(), 16);
    shared.have.lock().unwrap().set(1);
    assert_eq!(shared.left(), 0);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn boundary_pieces_are_not_served() {
    let info = torrent_info(16, 2, &[(20, false), (12, false)]);
    let selection = metadata::FileSelection::from_indices(&info, &[0]).unwrap();
    let data = vec![0xab; info.total_length as usize];
    let (shared, directory) = shared_with_selection(&info, &selection, &data, &[true, true]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut stream = PeerStream::Plain(socket);
        // The fully stored piece is served...
        assert!(serve_request(&mut stream, &shared, 0, 0, 16).unwrap());
        // ...but the boundary piece is refused even though it is in `have`.
        assert!(!serve_request(&mut stream, &shared, 1, 0, 16).unwrap());
    });
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut wire_buf: Vec<u8> = Vec::new();
    match wire::read_message_buf(&mut socket, &mut wire_buf).unwrap() {
        Some(wire::Message::Piece { index, data, .. }) => {
            assert_eq!(index, 0);
            assert_eq!(data, vec![0xab; 16]);
        }
        other => panic!("expected the stored piece, got {other:?}"),
    }
    // The refused request writes nothing; the session then closes.
    assert!(wire::read_message_buf(&mut socket, &mut wire_buf)
        .unwrap()
        .is_none());
    server.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn wanted_pieces_skip_padding_only_pieces() {
    // Three 16-byte pieces: real file | padding | real file.
    let info = torrent_info(16, 3, &[(16, false), (16, true), (16, false)]);
    let wanted = wanted_pieces(&info);
    assert!(wanted.get(0));
    assert!(!wanted.get(1));
    assert!(wanted.get(2));
}

#[test]
fn wanted_pieces_keep_pieces_shared_with_padding() {
    // 20 bytes of data then 12 bytes of padding: piece 1 spans both, and
    // blocks are requested per piece, so it has to stay wanted.
    let info = torrent_info(16, 2, &[(20, false), (12, true)]);
    let wanted = wanted_pieces(&info);
    assert!(wanted.get(0));
    assert!(wanted.get(1));
}

#[test]
fn remaining_wanted_ignores_unwanted_pieces() {
    let wanted = bits(&[true, false, true]);
    assert_eq!(remaining_wanted(&bits(&[true, false, false]), &wanted), 1);
    assert_eq!(remaining_wanted(&bits(&[false, false, false]), &wanted), 2);
    assert_eq!(remaining_wanted(&bits(&[true, false, true]), &wanted), 0);
}

#[test]
fn partial_seed_has_every_wanted_piece_but_not_all() {
    let wanted = bits(&[true, false, true]);
    assert!(is_partial_seed(&bits(&[true, false, true]), &wanted));
    assert!(!is_partial_seed(&bits(&[true, false, false]), &wanted));
    // Having every piece makes it a full seed, not a partial one.
    assert!(!is_partial_seed(&bits(&[true, true, true]), &wanted));
    // A peer that wants nothing is upload-only too.
    assert!(is_partial_seed(&Bitfield::new(3), &Bitfield::new(3)));
}

#[test]
fn rarest_piece_is_preferred() {
    let have = Bitfield::new(4);
    let availability = [5u32, 1, 3, 1];
    let queue: VecDeque<u32> = (0..4).collect();
    let mut best = None;
    for position in 0..queue.len() {
        let piece = queue[position] as usize;
        if have.get(piece) {
            continue;
        }
        let score = availability[piece];
        if best
            .map(|best: usize| score < availability[queue[best] as usize])
            .unwrap_or(true)
        {
            best = Some(position);
        }
    }
    assert_eq!(best, Some(1));
}

#[test]
fn allowed_fast_restricts_choice_while_choking() {
    let have = Bitfield::new(8);
    let availability = [9u32, 1, 5, 2, 8, 3, 7, 4];
    let queue: VecDeque<u32> = (0..8).collect();
    let allowed: BTreeSet<u32> = [2, 5].into_iter().collect();

    // Unchoked: the rarest piece overall wins.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, None, None),
        Some(1)
    );
    // Choked: only allowed-fast pieces are considered, rarest first.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, Some(&allowed), None),
        Some(5)
    );
    // An empty allowed set yields nothing.
    assert_eq!(
        choose_piece(
            &queue,
            &have,
            &availability,
            None,
            Some(&BTreeSet::new()),
            None
        ),
        None
    );
}

#[test]
fn allowed_fast_is_found_anywhere_in_the_queue() {
    // A queue deeper than the old claim window: an allowed-fast piece at the
    // back must still be found.
    let pieces = 68u32;
    let have = Bitfield::new(pieces as usize);
    let availability = vec![0u32; pieces as usize];
    let queue: VecDeque<u32> = (0..pieces).collect();
    let last = pieces - 1;
    let allowed: BTreeSet<u32> = [last].into_iter().collect();

    // Unchoked: the rarest piece overall wins (ties keep the front).
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, None, None),
        Some(0)
    );
    // A restricted scan covers the whole queue and finds the allowed piece.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, Some(&allowed), None),
        Some(last as usize)
    );
}

#[test]
fn allowed_fast_skips_pieces_we_have_or_peer_lacks() {
    let mut have = Bitfield::new(4);
    have.set(1);
    let availability = [1u32, 1, 1, 1];
    let queue: VecDeque<u32> = (0..4).collect();
    let allowed: BTreeSet<u32> = [1, 2].into_iter().collect();

    // Piece 1 is already ours.
    assert_eq!(
        choose_piece(&queue, &have, &availability, None, Some(&allowed), None),
        Some(2)
    );
    let mut peer_has = Bitfield::new(4);
    peer_has.set(3);
    // Neither remaining allowed piece is served by this peer.
    assert_eq!(
        choose_piece(
            &queue,
            &have,
            &availability,
            Some(&peer_has),
            Some(&allowed),
            None
        ),
        None
    );
}
