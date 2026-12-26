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

/// A burst of encoded requests decodes exactly like individually written
/// messages, byte for byte.
#[test]
fn encoded_request_bursts_decode_like_individual_messages() {
    let mut batch = Vec::new();
    encode_request(&mut batch, 3, 2, wire::BLOCK_SIZE).unwrap();
    encode_request(&mut batch, 0, 0, 4).unwrap();
    assert_eq!(batch.len(), 2 * TRIPLET_MESSAGE_SIZE);

    let mut reader: &[u8] = &batch;
    let mut wire_buf: Vec<u8> = Vec::new();
    let first = wire::read_message_buf(&mut reader, &mut wire_buf)
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        wire::Message::Request {
            index: 3,
            begin: 2 * wire::BLOCK_SIZE,
            length: wire::BLOCK_SIZE,
        }
    );
    let second = wire::read_message_buf(&mut reader, &mut wire_buf)
        .unwrap()
        .unwrap();
    assert_eq!(
        second,
        wire::Message::Request {
            index: 0,
            begin: 0,
            length: 4,
        }
    );
    // Nothing extra followed the burst.
    assert!(wire::read_message_buf(&mut reader, &mut wire_buf)
        .unwrap()
        .is_none());
}

/// `request_block`'s stack encoding matches a plainly written request.
#[test]
fn request_block_encoding_matches_wire_message() {
    let mut wire_bytes = Vec::new();
    wire::write_message(
        &mut wire_bytes,
        &wire::Message::Request {
            index: 7,
            begin: 3 * wire::BLOCK_SIZE,
            length: 5,
        },
    )
    .unwrap();
    let mut encoded = [0u8; TRIPLET_MESSAGE_SIZE];
    let mut sink: &mut [u8] = &mut encoded;
    encode_request(&mut sink, 7, 3, 5).unwrap();
    assert_eq!(TRIPLET_MESSAGE_SIZE - sink.len(), wire_bytes.len());
    assert_eq!(&encoded[..wire_bytes.len()], wire_bytes.as_slice());
}
