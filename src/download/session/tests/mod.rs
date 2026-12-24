use super::*;
use crate::bencode::Value;
use crate::metadata::FileEntry;

mod errors;
mod hashpiece;
mod holepunch;
mod merkle;
mod stall;
mod tracker;

/// Same, for a torrent with a specific info hash so tests that touch the
/// per-torrent tracker book do not see each other's state.
fn idle_shared_for(info_hash: [u8; 20]) -> (Arc<Shared>, PathBuf) {
    let info = TorrentInfo {
        name: "hp.bin".to_string(),
        piece_length: 8,
        pieces: vec![sha1::sha1(b"punch!!!")],
        files: vec![FileEntry {
            path: PathBuf::from("hp.bin"),
            length: 8,
            padding: false,
        }],
        is_multi: false,
        total_length: 8,
        private: false,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let directory =
        std::env::temp_dir().join(format!("rebound-holepunch-{}-{unique}", std::process::id()));
    let _ = std::fs::create_dir_all(&directory);
    let path = directory.join("hp.bin");
    let mut storage = Storage::create(&path, &info).unwrap();
    storage.write_at(0, b"punch!!!").unwrap();

    let mut have = Bitfield::new(1);
    have.set(0);
    let now = Instant::now();
    let shared = Arc::new(Shared {
        info_hash,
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
    (shared, directory)
}
