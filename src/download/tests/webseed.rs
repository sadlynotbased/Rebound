use super::*;

#[test]
fn http_seed_url_encodes_the_info_hash_and_piece() {
    // The info hash from the BEP 17 example.
    let hash: [u8; 20] = [
        0x9c, 0xd9, 0x69, 0x8a, 0xf5, 0x55, 0x75, 0x1a, 0x91, 0x86, 0xae, 0x06, 0x6c, 0x57, 0xea,
        0x21, 0x57, 0x23, 0x35, 0xe0,
    ];
    assert_eq!(
            http_seed_piece_url("http://seed.example/seed.php", &hash, 3),
            "http://seed.example/seed.php?info_hash=%9C%D9i%8A%F5Uu%1A%91%86%AE%06lW%EA%21W%235%E0&piece=3"
        );
    // An existing query string is extended rather than duplicated.
    assert_eq!(
            http_seed_piece_url("http://seed.example/seed.php?token=x", &[0; 20], 8),
            "http://seed.example/seed.php?token=x&info_hash=%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00%00&piece=8"
        );
}

/// A web-seed file mapping entry for tests.
fn seed_file(start: u64, length: u64, url: &str) -> WebSeedFile {
    WebSeedFile {
        start,
        length,
        url: url.to_string(),
    }
}

/// A torrent file entry for tests.
fn file_entry(path: &str, length: u64, padding: bool) -> metadata::FileEntry {
    metadata::FileEntry {
        path: PathBuf::from(path),
        length,
        padding,
    }
}

/// Torrent info with explicit file entries.
fn info_with_files(name: &str, piece_length: u64, files: Vec<metadata::FileEntry>) -> TorrentInfo {
    let total_length: u64 = files.iter().map(|file| file.length).sum();
    let pieces = total_length.div_ceil(piece_length.max(1)) as usize;
    TorrentInfo {
        name: name.to_string(),
        piece_length,
        pieces: vec![[0u8; 20]; pieces],
        files,
        is_multi: true,
        total_length,
        private: false,
    }
}

#[test]
fn web_seed_urls_are_taken_per_file_when_the_counts_match() {
    let info = info_with_files(
        "test",
        16,
        vec![
            file_entry("a.txt", 3, false),
            file_entry("pad", 5, true),
            file_entry("sub/b.bin", 4, false),
        ],
    );
    let urls = vec![
        "http://seed.example/a".to_string(),
        "http://seed.example/pad".to_string(),
        "http://seed.example/b".to_string(),
    ];
    let sources = multi_web_seed_sources(&info, &urls);
    assert_eq!(sources.len(), 1);
    assert_eq!(
        sources[0],
        vec![
            seed_file(0, 3, "http://seed.example/a"),
            // The padding file consumes its URL but is not mapped, though
            // it still advances the stream offset.
            seed_file(8, 4, "http://seed.example/b"),
        ]
    );
}

#[test]
fn web_seed_directory_url_gets_the_name_and_path() {
    // The BEP 19 example: root folder, torrent name, then the file path.
    assert_eq!(
        web_seed_file_url(
            "http://mirror.example/pub/",
            "michael",
            Path::new("Readme.txt")
        ),
        "http://mirror.example/pub/michael/Readme.txt"
    );
    // Every path component is encoded on its own, so spaces become %20
    // and a slash inside the name stays inside its segment.
    assert_eq!(
        web_seed_file_url(
            "http://mirror.example/pub/",
            "na me",
            Path::new("sub/my file.bin")
        ),
        "http://mirror.example/pub/na%20me/sub/my%20file.bin"
    );
}

#[test]
fn single_file_web_seed_directory_appends_the_torrent_name() {
    // BEP 19: only a trailing slash means "directory"; then the name is the
    // file inside it, encoded as one segment.
    assert_eq!(
        single_file_web_seed_url("http://mirror.example/pub/", "na me.bin"),
        "http://mirror.example/pub/na%20me.bin"
    );
    // A URL that names the file already stays untouched.
    assert_eq!(
        single_file_web_seed_url("http://mirror.example/pub/file.bin", "ignored"),
        "http://mirror.example/pub/file.bin"
    );
}

#[test]
fn web_seed_base_url_without_a_slash_is_a_directory_too() {
    assert_eq!(
        web_seed_file_url("http://mirror.example/pub", "test", Path::new("a/b.bin")),
        "http://mirror.example/pub/test/a/b.bin"
    );
    assert_eq!(
        web_seed_file_url("http://mirror.example", "a/b", Path::new("c")),
        "http://mirror.example/a%2Fb/c"
    );
}

#[test]
fn web_seed_base_urls_become_one_worker_per_mirror() {
    let info = info_with_files(
        "test",
        8,
        vec![
            file_entry("a.bin", 4, false),
            file_entry("b.bin", 6, false),
            file_entry("c.bin", 2, false),
        ],
    );
    // Two root folders for three files: neither is a per-file list.
    let urls = vec!["http://one/".to_string(), "http://two".to_string()];
    let sources = multi_web_seed_sources(&info, &urls);
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0][0], seed_file(0, 4, "http://one/test/a.bin"));
    assert_eq!(sources[0][1], seed_file(4, 6, "http://one/test/b.bin"));
    assert_eq!(sources[1][2], seed_file(10, 2, "http://two/test/c.bin"));
}

#[test]
fn piece_segments_follow_file_boundaries() {
    // Three files back to back: A [0, 10), B [10, 25), C [25, 40).
    let files = vec![
        seed_file(0, 10, "a"),
        seed_file(10, 15, "b"),
        seed_file(25, 15, "c"),
    ];
    // Starts at the stream start, ends inside B.
    assert_eq!(
        piece_segments(&files, 0, 16),
        vec![
            FileSegment {
                piece_offset: 0,
                file_offset: 0,
                length: 10,
                file: 0,
            },
            FileSegment {
                piece_offset: 10,
                file_offset: 0,
                length: 6,
                file: 1,
            },
        ]
    );
    // Starts inside A, ends inside B.
    assert_eq!(
        piece_segments(&files, 5, 16),
        vec![
            FileSegment {
                piece_offset: 0,
                file_offset: 5,
                length: 5,
                file: 0,
            },
            FileSegment {
                piece_offset: 5,
                file_offset: 0,
                length: 11,
                file: 1,
            },
        ]
    );
    // Entirely inside one file.
    assert_eq!(
        piece_segments(&files, 30, 5),
        vec![FileSegment {
            piece_offset: 0,
            file_offset: 5,
            length: 5,
            file: 2,
        }]
    );
}

#[test]
fn piece_segments_span_three_files() {
    let files = vec![
        seed_file(0, 10, "a"),
        seed_file(10, 15, "b"),
        seed_file(25, 15, "c"),
    ];
    // [8, 28): two bytes of A, all of B, three bytes of C.
    let segments = piece_segments(&files, 8, 20);
    assert_eq!(
        segments,
        vec![
            FileSegment {
                piece_offset: 0,
                file_offset: 8,
                length: 2,
                file: 0,
            },
            FileSegment {
                piece_offset: 2,
                file_offset: 0,
                length: 15,
                file: 1,
            },
            FileSegment {
                piece_offset: 17,
                file_offset: 0,
                length: 3,
                file: 2,
            },
        ]
    );
    assert_eq!(
        segments.iter().map(|segment| segment.length).sum::<u64>(),
        20
    );
}

/// Read one HTTP request head from `stream`.
fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

/// The `piece` query parameter of a request line.
fn requested_piece(request: &str) -> Option<u32> {
    let line = request.lines().next()?;
    let query = line.split('?').nth(1)?;
    query
        .split_whitespace()
        .next()?
        .split('&')
        .find_map(|pair| pair.strip_prefix("piece="))
        .and_then(|value| value.parse().ok())
}

/// Answer one piece request with the whole piece as the body.
fn serve_http_seed_piece(
    stream: &mut std::net::TcpStream,
    data: &[u8],
    piece_length: u64,
    piece: u32,
) {
    let start = piece as usize * piece_length as usize;
    let end = start.saturating_add(piece_length as usize).min(data.len());
    let Some(body) = data.get(start..end) else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

/// Serve `data` by piece index on loopback until `stop` is set.
///
/// Returns the seed URL and a handle yielding the piece indices that were
/// requested.
fn spawn_http_seed_server(
    data: Vec<u8>,
    piece_length: u64,
    stop: Arc<AtomicBool>,
) -> (String, thread::JoinHandle<Vec<u32>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/seed.php");
    let handle = thread::spawn(move || {
        let mut served = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(_) => break,
            };
            let request = read_http_request(&mut stream);
            let Some(piece) = requested_piece(&request) else {
                continue;
            };
            served.push(piece);
            serve_http_seed_piece(&mut stream, &data, piece_length, piece);
        }
        served
    });
    (url, handle)
}

/// Shared download state for a torrent, ready to fetch every wanted piece.
fn shared_for(info: &TorrentInfo, storage: Storage) -> Arc<Shared> {
    let num_pieces = info.piece_count();
    let wanted = wanted_pieces(info);
    let queue: VecDeque<u32> = (0..num_pieces as u32)
        .filter(|index| wanted.get(*index as usize))
        .collect();
    let remaining = queue.len();
    let now = Instant::now();
    Arc::new(Shared {
        info_hash: [0x42; 20],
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
        piece_length: info.piece_length,
        total_length: info.total_length,
        num_pieces,
        wanted,
        have: Mutex::new(Bitfield::new(num_pieces)),
        servable: all_pieces(num_pieces),
        availability: Mutex::new(vec![0; num_pieces]),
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
    })
}

#[test]
fn http_seed_worker_fetches_pieces_of_a_multi_file_torrent() {
    // Three files of 4 + 6 + 2 bytes, split into two 8-byte pieces. The first
    // piece spans two files, which BEP 17 serves as one indexed request.
    let data = b"AAAABBBBBBCC".to_vec();
    let piece_length = 8u64;
    let files = vec![
        file_entry("a.bin", 4, false),
        file_entry("b.bin", 6, false),
        file_entry("c.bin", 2, false),
    ];
    let mut info = info_with_files("multi", piece_length, files);
    info.pieces = data.chunks(piece_length as usize).map(sha1::sha1).collect();

    let directory = std::env::temp_dir().join(format!(
        "rebound-http-seed-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let storage = Storage::create(&directory, &info).unwrap();
    let shared = shared_for(&info, storage);

    let stop = Arc::new(AtomicBool::new(false));
    let (url, server) = spawn_http_seed_server(data.clone(), piece_length, Arc::clone(&stop));
    download_from_web_seed("http seed", Arc::clone(&shared), |piece, shared| {
        fetch_piece_from_http_seed(&url, piece, shared)
    });
    stop.store(true, Ordering::Relaxed);

    // Both pieces were claimed, fetched by index and accepted.
    assert_eq!(server.join().unwrap(), vec![0, 1]);
    assert_eq!(shared.remaining.load(Ordering::Relaxed), 0);
    assert!(shared.finished.load(Ordering::Relaxed));
    let have = shared.have.lock().unwrap().clone();
    assert!(have.get(0) && have.get(1));

    // The multi-file storage got the whole concatenated stream back.
    let mut on_disk = vec![0u8; data.len()];
    shared
        .storage
        .lock()
        .unwrap()
        .read_at(0, &mut on_disk)
        .unwrap();
    assert_eq!(on_disk, data);

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn piece_segments_skip_padding_gaps() {
    // A [0, 10), 10 bytes of padding, B [20, 30).
    let files = vec![seed_file(0, 10, "a"), seed_file(20, 10, "b")];
    // Entirely inside the padding gap: nothing to request.
    assert!(piece_segments(&files, 12, 4).is_empty());
    // Starts in the padding, ends inside B.
    assert_eq!(
        piece_segments(&files, 15, 10),
        vec![FileSegment {
            piece_offset: 5,
            file_offset: 0,
            length: 5,
            file: 1,
        }]
    );
}
